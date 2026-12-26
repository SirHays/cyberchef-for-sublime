"""Pure-Python implementations of all 34 CyberChef 'Networking' operations."""
import base64
import hashlib
import ipaddress
import json
import re
import ssl
import struct
import urllib.error
import urllib.parse
import urllib.request

from .core import (
    bytes_to_str,
    hex_to_bytes,
    latin1_bytes,
    normalize_args,
    register,
    resolve_delim,
    to_bytes,
)


# ---------------------------------------------------------------------------
# Shared packet / binary input helpers
# ---------------------------------------------------------------------------

def _decode_fmt(data, fmt):
    fmt_u = str(fmt or "Hex").upper()
    if fmt_u == "HEX":
        return hex_to_bytes(data)
    if fmt_u == "BASE64":
        s = re.sub(r"\s+", "", str(data))
        s += "=" * ((4 - len(s) % 4) % 4)
        return base64.b64decode(s)
    return latin1_bytes(data) if isinstance(data, str) else bytes(data)


def _auto_packet_bytes(data):
    """Return (bytes, was_hex) for strip ops that may receive raw bytes or hex strings."""
    if isinstance(data, (bytes, bytearray)):
        return bytes(data), False
    s = str(data)
    st = re.sub(r"\s+", "", s)
    if len(st) >= 16 and len(st) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", st):
        return bytes.fromhex(st), True
    return latin1_bytes(s), False


def _strip_header(data, min_len, short_err, off_fn):
    b, was_hex = _auto_packet_bytes(data)
    if len(b) < min_len:
        raise ValueError(short_err)
    payload = b[off_fn(b):]
    return payload.hex() if was_hex else bytes_to_str(payload)


def _tcpip_checksum(data):
    if len(data) % 2 == 1:
        data = data + b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _is_grease(val):
    return (val & 0x0F0F) == 0x0A0A and ((val >> 8) == (val & 0xFF))


# ---------------------------------------------------------------------------
# HTTP & DNS over HTTPS
# ---------------------------------------------------------------------------

@register("HTTP request")
def http_request(data, args):
    method, url, headers_text, _mode, show_meta = normalize_args("HTTP request", args)
    url = str(url or "").strip()
    if not url:
        return "Error: No URL provided."
    if not re.match(r"^https?://", url, re.I):
        return f"Error: Invalid URL scheme in '{url}' (expected http:// or https://)."

    headers = {}
    for line in str(headers_text or "").splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            if k.strip():
                headers[k.strip()] = v.strip()

    method_u = str(method or "GET").upper()
    body = None
    if method_u in ("POST", "PUT", "PATCH", "DELETE") and data:
        body = to_bytes(data)

    req = urllib.request.Request(url, data=body, headers=headers, method=method_u)
    try:
        ctx = ssl.create_default_context()
        with urllib.request.urlopen(req, timeout=10, context=ctx) as resp:
            raw_body = resp.read()
            text = bytes_to_str(raw_body)
            if show_meta:
                hdrs = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
                return f"Status: {resp.status} {resp.reason}\n{hdrs}\n\n{text}"
            return text
    except urllib.error.HTTPError as e:
        err_body = ""
        try:
            err_body = bytes_to_str(e.read())
        except Exception:
            pass
        if show_meta:
            return f"HTTP Error {e.code}: {e.reason}\n\n{err_body}"
        return f"HTTP Error {e.code}: {e.reason}"
    except Exception as e:
        return f"HTTP request error: {e}"


@register("DNS over HTTPS")
def dns_over_https(data, args):
    resolver, rtype, answer_only, disable_dnssec = normalize_args("DNS over HTTPS", args)
    domain = str(data or "").strip()
    if not domain:
        return "Error: No domain name provided."
    base_url = str(resolver or "https://cloudflare-dns.com/dns-query").strip()
    if base_url.lower() == "cloudflare":
        base_url = "https://cloudflare-dns.com/dns-query"
    elif base_url.lower() == "google":
        base_url = "https://dns.google.com/resolve"

    params = {"name": domain, "type": str(rtype or "A")}
    if disable_dnssec:
        params["cd"] = "1"
    sep = "&" if "?" in base_url else "?"
    full_url = f"{base_url}{sep}{urllib.parse.urlencode(params)}"
    req = urllib.request.Request(full_url, headers={"Accept": "application/dns-json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            obj = json.loads(resp.read().decode("utf-8", "replace"))
        if answer_only:
            answers = obj.get("Answer") or []
            return "\n".join(str(a.get("data", "")) for a in answers)
        return json.dumps(obj, indent=2)
    except Exception as e:
        return f"DNS over HTTPS error: {e}"


@register("Strip HTTP headers")
def strip_http_headers(data, args):
    normalize_args("Strip HTTP headers", args)
    s = data if isinstance(data, str) else bytes_to_str(data)
    m = re.search(r"\r?\n\r?\n", s)
    if m:
        return s[m.end():]
    return s


@register("Dechunk HTTP response")
def dechunk_http_response(data, args):
    normalize_args("Dechunk HTTP response", args)
    raw = latin1_bytes(data) if isinstance(data, str) else bytes(data)
    out = bytearray()
    pos = 0
    n = len(raw)
    while pos < n:
        # Read chunk size line
        eol = raw.find(b"\n", pos)
        if eol == -1:
            break
        line = raw[pos:eol].rstrip(b"\r").decode("ascii", "replace").strip()
        pos = eol + 1
        if not line:
            continue
        size_hex = line.split(";", 1)[0].strip()
        try:
            chunk_len = int(size_hex, 16)
        except ValueError:
            raise ValueError(f"Invalid chunk size: '{line}'")
        if chunk_len == 0:
            break
        out.extend(raw[pos:pos + chunk_len])
        pos += chunk_len
        if pos < n and raw[pos:pos + 2] == b"\r\n":
            pos += 2
        elif pos < n and raw[pos:pos + 1] == b"\n":
            pos += 1
    return bytes_to_str(bytes(out))


# ---------------------------------------------------------------------------
# Ethernet, IPv4, IPv6, TCP, UDP, TLS
# ---------------------------------------------------------------------------

ETHERTYPES = {
    0x0800: "IPv4", 0x0806: "ARP", 0x0842: "Wake-on-LAN",
    0x8100: "802.1Q VLAN", 0x86DD: "IPv6", 0x8847: "MPLS unicast",
    0x88A8: "802.1ad QinQ", 0x88CC: "LLDP",
}

IP_PROTOCOLS = {
    1: "ICMP", 2: "IGMP", 4: "IP-in-IP", 6: "TCP", 17: "UDP",
    41: "IPv6", 47: "GRE", 50: "ESP", 51: "AH", 58: "ICMPv6",
    89: "OSPF", 132: "SCTP",
}


def _fmt_mac(b):
    return ":".join(f"{x:02x}" for x in b)


@register("Parse Ethernet frame")
def parse_ethernet_frame(data, args):
    in_type, ret_type = normalize_args("Parse Ethernet frame", args)
    b = _decode_fmt(data, in_type)
    if len(b) < 14:
        raise ValueError("Ethernet frame must be at least 14 bytes")
    dst_mac = _fmt_mac(b[0:6])
    src_mac = _fmt_mac(b[6:12])
    off = 12
    vlans = []
    ethertype = struct.unpack_from(">H", b, off)[0]
    off += 2
    while ethertype in (0x8100, 0x88A8) and off + 4 <= len(b):
        tci = struct.unpack_from(">H", b, off)[0]
        pcp = (tci >> 13) & 0x07
        dei = (tci >> 12) & 0x01
        vid = tci & 0x0FFF
        vlans.append(f"TPID=0x{ethertype:04x}, PCP={pcp}, DEI={dei}, VID={vid}")
        ethertype = struct.unpack_from(">H", b, off + 2)[0]
        off += 4
    payload = b[off:]

    rt = str(ret_type)
    if rt == "Packet data":
        return bytes_to_str(payload)
    if rt == "Packet data (hex)":
        return payload.hex()

    lines = [
        f"Destination MAC: {dst_mac}",
        f"Source MAC:      {src_mac}",
    ]
    for i, v in enumerate(vlans, 1):
        lines.append(f"VLAN Tag {i}:      {v}")
    et_name = ETHERTYPES.get(ethertype, "Unknown")
    lines.append(f"EtherType:       0x{ethertype:04x} ({et_name})")
    lines.append(f"Payload ({len(payload)} bytes):")
    lines.append(payload.hex())
    return "\n".join(lines)


@register("Parse IPv4 header")
def parse_ipv4_header(data, args):
    in_fmt, out_fmt = normalize_args("Parse IPv4 header", args)
    b = _decode_fmt(data, in_fmt)
    if len(b) < 20:
        raise ValueError("IPv4 header must be at least 20 bytes")
    ver = b[0] >> 4
    ihl = (b[0] & 0x0F) * 4
    if ihl < 20 or len(b) < ihl:
        raise ValueError(f"Invalid IPv4 IHL: {ihl}")
    tos = b[1]
    dscp, ecn = tos >> 2, tos & 0x03
    total_len = struct.unpack_from(">H", b, 2)[0]
    ident = struct.unpack_from(">H", b, 4)[0]
    flags_frag = struct.unpack_from(">H", b, 6)[0]
    flags = flags_frag >> 13
    frag_off = flags_frag & 0x1FFF
    ttl = b[8]
    proto = b[9]
    csum = struct.unpack_from(">H", b, 10)[0]
    src_ip = ".".join(str(x) for x in b[12:16])
    dst_ip = ".".join(str(x) for x in b[16:20])
    opts = b[20:ihl]
    payload = b[ihl:]

    calc_csum = _tcpip_checksum(b[:10] + b"\x00\x00" + b[12:ihl])
    csum_ok = "Valid" if calc_csum == csum else f"Invalid (expected 0x{calc_csum:04x})"

    ofmt = str(out_fmt)
    if ofmt == "Data (hex)":
        return payload.hex()
    if ofmt == "Data (raw)":
        return bytes_to_str(payload)

    flag_list = []
    if flags & 0x04:
        flag_list.append("Reserved")
    if flags & 0x02:
        flag_list.append("DF")
    if flags & 0x01:
        flag_list.append("MF")
    lines = [
        f"Version:         {ver}",
        f"Header Length:   {ihl} bytes (IHL={ihl // 4})",
        f"TOS / DSCP+ECN:  0x{tos:02x} (DSCP={dscp}, ECN={ecn})",
        f"Total Length:    {total_len} bytes",
        f"Identification:  0x{ident:04x} ({ident})",
        f"Flags:           0x{flags:x} ({', '.join(flag_list) if flag_list else 'None'})",
        f"Fragment Offset: {frag_off} ({frag_off * 8} bytes)",
        f"TTL:             {ttl}",
        f"Protocol:        {proto} ({IP_PROTOCOLS.get(proto, 'Unknown')})",
        f"Checksum:        0x{csum:04x} ({csum_ok})",
        f"Source IP:       {src_ip}",
        f"Destination IP:  {dst_ip}",
    ]
    if opts:
        lines.append(f"Options ({len(opts)} bytes): {opts.hex()}")
    lines.append(f"Payload ({len(payload)} bytes): {payload[:64].hex()}{'...' if len(payload) > 64 else ''}")
    return "\n".join(lines)


_DOC_NET = ipaddress.IPv6Network("2001:db8::/32")
_NAT64_NET = ipaddress.IPv6Network("64:ff9b::/96")


def _ipv6_transitions(ip):
    found = []
    if ip.sixtofour:
        found.append(("6to4", str(ip.sixtofour)))
    if ip.ipv4_mapped:
        found.append(("IPv4-mapped", str(ip.ipv4_mapped)))
    if ip.teredo:
        srv, cli = ip.teredo
        found.append(("Teredo Server", str(srv)))
        found.append(("Teredo Client", str(cli)))
    if ip in _NAT64_NET:
        found.append(("NAT64", str(ipaddress.IPv4Address(ip.packed[12:16]))))
    if ip.packed[8:12] in (b"\x00\x00\x5e\xfe", b"\x02\x00\x5e\xfe"):
        found.append(("ISATAP", str(ipaddress.IPv4Address(ip.packed[12:16]))))
    return found


def _mac_to_eui64(mac_hex):
    mb = bytearray.fromhex(mac_hex)
    mb[0] ^= 0x02
    eui = bytes(mb[:3]) + b"\xff\xfe" + bytes(mb[3:])
    return ":".join(eui[i:i + 2].hex() for i in range(0, 8, 2))


def _ipv4_hdr_off(b):
    ihl = (b[0] & 0x0F) * 4
    if ihl < 20 or ihl > len(b):
        raise ValueError("Invalid IPv4 header length")
    return ihl


@register("Strip IPv4 header")
def strip_ipv4_header(data, args):
    normalize_args("Strip IPv4 header", args)
    return _strip_header(data, 20, "IPv4 packet too short", _ipv4_hdr_off)


@register("Parse IPv6 address")
def parse_ipv6_address(data, args):
    normalize_args("Parse IPv6 address", args)
    s = str(data).strip()
    if not s:
        return ""
    ip = ipaddress.IPv6Address(s.split("/", 1)[0])
    lines = [
        f"Short:     {ip.compressed}",
        f"Long:      {ip.exploded}",
        f"Integer:   {int(ip)}",
        f"Hex:       0x{int(ip):032x}",
    ]
    scopes = [
        label for cond, label in (
            (ip.is_unspecified, "Unspecified (::/128)"),
            (ip.is_loopback, "Loopback (::1/128)"),
            (ip.is_link_local, "Link-Local (fe80::/10)"),
            (ip.is_site_local, "Site-Local (fec0::/10)"),
            (ip.is_private, "Unique Local / Private"),
            (ip.is_multicast, "Multicast (ff00::/8)"),
            (ip.is_global, "Global Unicast"),
            (ip in _DOC_NET, "Documentation (2001:db8::/32)"),
        ) if cond
    ]
    for kind, val in _ipv6_transitions(ip):
        if kind == "Teredo Server":
            srv, cli = ip.teredo
            flags = struct.unpack_from(">H", ip.packed, 8)[0]
            port = struct.unpack_from(">H", ip.packed, 10)[0] ^ 0xFFFF
            scopes.append(f"Teredo (Server: {srv}, Client: {cli}, Port: {port}, Flags: 0x{flags:04x})")
        elif kind == "Teredo Client":
            continue
        elif kind == "IPv4-mapped":
            scopes.append(f"IPv4-mapped ({val})")
        else:
            scopes.append(f"{kind} (Embedded IPv4: {val})")
    lines.append(f"Type/Info: {', '.join(scopes) if scopes else 'Standard IPv6'}")
    return "\n".join(lines)


@register("IPv6 Transition Addresses")
def ipv6_transition_addresses(data, args):
    ignore_ranges, remove_headers = normalize_args("IPv6 Transition Addresses", args)
    results = []
    for token in re.split(r"[\s,;]+", str(data).strip()):
        if not token:
            continue
        try:
            v4 = ipaddress.IPv4Address(token.split("/")[0])
            b = v4.packed
            h1, h2 = b[0:2].hex(), b[2:4].hex()
            sixtofour = ipaddress.IPv6Address(f"2002:{h1}:{h2}::").compressed
            mapped = ipaddress.IPv6Address(f"::ffff:{v4}").compressed
            nat64 = ipaddress.IPv6Address(f"64:ff9b::{h1}:{h2}").compressed
            isatap = f"fe80::5efe:{v4}"
            teredo = ipaddress.IPv6Address(b"\x20\x01\x00\x00" + b + b"\x00\x00\xff\xff" + bytes(x ^ 0xFF for x in b)).compressed
            if remove_headers:
                results.extend([sixtofour, mapped, nat64, isatap, teredo])
            else:
                results.append(
                    f"IPv4 {v4}:\n"
                    f"  6to4:        {sixtofour}/48\n"
                    f"  IPv4-mapped: {mapped}\n"
                    f"  NAT64:       {nat64}\n"
                    f"  ISATAP:      {isatap}\n"
                    f"  Teredo:      {teredo}"
                )
            continue
        except ValueError:
            pass

        try:
            v6 = ipaddress.IPv6Address(token.split("/")[0])
            found = _ipv6_transitions(v6)
            if remove_headers:
                results.extend(v for _, v in found)
            else:
                desc = ", ".join(f"{k}: {v}" for k, v in found) if found else "No transition IPv4 embedded"
                results.append(f"IPv6 {v6.compressed} -> {desc}")
            continue
        except ValueError:
            pass

        mac_hex = re.sub(r"[:-]", "", token)
        if re.fullmatch(r"[0-9a-fA-F]{12}", mac_hex):
            eui_str = _mac_to_eui64(mac_hex)
            if remove_headers:
                results.append(eui_str)
            else:
                results.append(f"MAC {token} -> EUI-64: {eui_str} (Link-Local: fe80::{eui_str})")

    return "\n".join(results)


def _append_v4_enum(out, ips, count, kind, allow_large):
    if count > 65536 and not allow_large:
        out.append(f"({kind} of {count} IPs exceeds 65536; enable 'Allow large queries' to enumerate)")
    else:
        out.extend(str(ip) for ip in ips)


@register("Parse IP range")
def parse_ip_range(data, args):
    inc_info, enum_ips, allow_large = normalize_args("Parse IP range", args)
    out = []
    for raw_line in str(data).splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if "-" in line and "/" not in line:
            left, right = [p.strip() for p in line.split("-", 1)]
            start_ip = ipaddress.ip_address(left)
            end_ip = ipaddress.ip_address(right)
            if int(end_ip) < int(start_ip):
                start_ip, end_ip = end_ip, start_ip
            count = int(end_ip) - int(start_ip) + 1
            if inc_info:
                out.append(f"Range: {start_ip} - {end_ip}\nTotal addresses: {count}")
            if enum_ips and start_ip.version == 4:
                _append_v4_enum(out, (ipaddress.IPv4Address(i) for i in range(int(start_ip), int(end_ip) + 1)), count, "Range", allow_large)
            continue

        net = ipaddress.ip_network(line, strict=False)
        if inc_info:
            lines = [
                f"Network:   {net.with_prefixlen}",
                f"Netmask:   {net.netmask}",
                f"Hostmask:  {net.hostmask}",
                f"Total IPs: {net.num_addresses}",
            ]
            if net.version == 4:
                lines.append(f"Broadcast: {net.broadcast_address}")
                if net.num_addresses >= 4:
                    lines.append(f"Usable:    {net.network_address + 1} - {net.broadcast_address - 1}")
            out.append("\n".join(lines))
        if enum_ips and net.version == 4:
            _append_v4_enum(out, net, net.num_addresses, "Subnet", allow_large)
    return "\n".join(out)


@register("Group IP addresses")
def group_ip_addresses(data, args):
    delim_name, cidr, only_subnets = normalize_args("Group IP addresses", args)
    delim = resolve_delim(delim_name, "\n")
    cidr = int(cidr or 24)
    tokens = [t.strip() for t in data.split(delim) if t.strip()] if delim else [t.strip() for t in data.splitlines() if t.strip()]
    groups = {}
    for tok in tokens:
        ip = ipaddress.ip_address(tok)
        prefix = min(cidr, 32 if ip.version == 4 else 128)
        net = str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))
        groups.setdefault(net, []).append(str(ip))

    if only_subnets:
        return "\n".join(groups.keys())
    lines = []
    for net, ips in groups.items():
        lines.append(f"{net} ({len(ips)}):")
        for ip in ips:
            lines.append(f"  {ip}")
    return "\n".join(lines)


TCP_FLAGS = [
    (0x80, "CWR"), (0x40, "ECE"), (0x20, "URG"), (0x10, "ACK"),
    (0x08, "PSH"), (0x04, "RST"), (0x02, "SYN"), (0x01, "FIN"),
]


@register("Parse TCP")
def parse_tcp(data, args):
    in_fmt = normalize_args("Parse TCP", args)[0]
    b = _decode_fmt(data, in_fmt)
    if len(b) < 20:
        raise ValueError("TCP header must be at least 20 bytes")
    sport, dport, seq, ack = struct.unpack_from(">HHII", b, 0)
    doff = (b[12] >> 4) * 4
    if doff < 20 or doff > len(b):
        raise ValueError(f"Invalid TCP data offset: {doff}")
    flags_b = b[13]
    flags_set = [name for mask, name in TCP_FLAGS if flags_b & mask]
    win, csum, urgp = struct.unpack_from(">HHH", b, 14)
    opts = b[20:doff]
    payload = b[doff:]
    lines = [
        f"Source Port:      {sport}",
        f"Destination Port: {dport}",
        f"Sequence Number:  {seq} (0x{seq:08x})",
        f"Ack Number:       {ack} (0x{ack:08x})",
        f"Header Length:    {doff} bytes",
        f"Flags:            0x{flags_b:02x} ({', '.join(flags_set) if flags_set else 'None'})",
        f"Window Size:      {win}",
        f"Checksum:         0x{csum:04x}",
        f"Urgent Pointer:   {urgp}",
    ]
    if opts:
        lines.append(f"Options ({len(opts)} bytes): {opts.hex()}")
    lines.append(f"Payload ({len(payload)} bytes): {payload[:64].hex()}{'...' if len(payload) > 64 else ''}")
    return "\n".join(lines)


def _tcp_hdr_off(b):
    doff = (b[12] >> 4) * 4
    if doff < 20 or doff > len(b):
        raise ValueError("Invalid TCP data offset")
    return doff


@register("Strip TCP header")
def strip_tcp_header(data, args):
    normalize_args("Strip TCP header", args)
    return _strip_header(data, 20, "TCP segment too short", _tcp_hdr_off)


@register("Parse UDP")
def parse_udp(data, args):
    in_fmt = normalize_args("Parse UDP", args)[0]
    b = _decode_fmt(data, in_fmt)
    if len(b) < 8:
        raise ValueError("UDP header must be at least 8 bytes")
    sport, dport, length, csum = struct.unpack_from(">HHHH", b, 0)
    payload = b[8:]
    return "\n".join([
        f"Source Port:      {sport}",
        f"Destination Port: {dport}",
        f"Length:           {length} bytes",
        f"Checksum:         0x{csum:04x}",
        f"Payload ({len(payload)} bytes): {payload[:64].hex()}{'...' if len(payload) > 64 else ''}",
    ])


@register("Strip UDP header")
def strip_udp_header(data, args):
    normalize_args("Strip UDP header", args)
    return _strip_header(data, 8, "UDP datagram too short", lambda _b: 8)


TLS_CONTENT_TYPES = {20: "ChangeCipherSpec", 21: "Alert", 22: "Handshake", 23: "ApplicationData", 24: "Heartbeat"}
TLS_VERSIONS = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
TLS_HS_TYPES = {
    0: "HelloRequest", 1: "ClientHello", 2: "ServerHello", 4: "NewSessionTicket",
    11: "Certificate", 12: "ServerKeyExchange", 13: "CertificateRequest",
    14: "ServerHelloDone", 15: "CertificateVerify", 16: "ClientKeyExchange", 20: "Finished",
}
TLS_EXT_NAMES = {
    0x0000: "server_name", 0x0005: "status_request", 0x000A: "supported_groups",
    0x000B: "ec_point_formats", 0x000D: "signature_algorithms", 0x0010: "ALPN",
    0x0012: "signed_certificate_timestamp", 0x0017: "extended_master_secret",
    0x0023: "session_ticket", 0x002B: "supported_versions", 0x002D: "psk_key_exchange_modes",
    0x0033: "key_share", 0xFF01: "renegotiation_info",
}


def _parse_tls_extensions(buf, off, total_len):
    exts = []
    end = min(len(buf), off + total_len)
    while off + 4 <= end:
        etype, elen = struct.unpack_from(">HH", buf, off)
        off += 4
        edata = buf[off:off + elen]
        off += elen
        exts.append((etype, edata))
    return exts


def _extract_tls_sni(edata):
    if len(edata) < 5:
        return []
    list_len = struct.unpack_from(">H", edata, 0)[0]
    off = 2
    end = min(len(edata), 2 + list_len)
    names = []
    while off + 3 <= end:
        ntype = edata[off]
        nlen = struct.unpack_from(">H", edata, off + 1)[0]
        off += 3
        if ntype == 0:
            names.append(edata[off:off + nlen].decode("utf-8", "replace"))
        off += nlen
    return names


def _extract_tls_alpn(edata):
    if len(edata) < 2:
        return []
    list_len = struct.unpack_from(">H", edata, 0)[0]
    off = 2
    end = min(len(edata), 2 + list_len)
    protos = []
    while off < end:
        plen = edata[off]
        off += 1
        protos.append(edata[off:off + plen].decode("ascii", "replace"))
        off += plen
    return protos


def _parse_tls_hello_body(hs_type, body):
    """Parse ClientHello (1) or ServerHello (2) body starting after 4B handshake header."""
    if len(body) < 34:
        raise ValueError("Truncated TLS Hello")
    ver = struct.unpack_from(">H", body, 0)[0]
    random_b = body[2:34]
    sid_len = body[34]
    off = 35
    sid = body[off:off + sid_len]
    off += sid_len

    ciphers = []
    comp_methods = []
    exts = []
    if hs_type == 1:
        cs_len = struct.unpack_from(">H", body, off)[0]
        off += 2
        for i in range(0, cs_len, 2):
            if off + i + 2 <= len(body):
                ciphers.append(struct.unpack_from(">H", body, off + i)[0])
        off += cs_len
        cm_len = body[off]
        off += 1
        comp_methods = list(body[off:off + cm_len])
        off += cm_len
    elif hs_type == 2:
        ciphers.append(struct.unpack_from(">H", body, off)[0])
        off += 2
        comp_methods.append(body[off])
        off += 1

    if off + 2 <= len(body):
        ext_len = struct.unpack_from(">H", body, off)[0]
        off += 2
        exts = _parse_tls_extensions(body, off, ext_len)

    return {
        "version": ver,
        "random": random_b,
        "session_id": sid,
        "ciphers": ciphers,
        "comp_methods": comp_methods,
        "extensions": exts,
    }


def _extract_handshake_payload(raw, expected_hs_type=None):
    """Accept either TLS Record (0x16 ...) or Handshake message directly (0x01/0x02 ...)."""
    if len(raw) >= 5 and raw[0] == 22 and raw[1] == 3:
        rec_len = struct.unpack_from(">H", raw, 3)[0]
        hs = raw[5:5 + rec_len]
    else:
        hs = raw
    if len(hs) < 4:
        raise ValueError("Truncated TLS handshake message")
    hs_type = hs[0]
    if expected_hs_type is not None and hs_type != expected_hs_type:
        raise ValueError(f"Expected TLS handshake type {expected_hs_type}, got {hs_type}")
    hs_len = (hs[1] << 16) | (hs[2] << 8) | hs[3]
    return hs_type, hs[4:4 + hs_len]


@register("Parse TLS record")
def parse_tls_record(data, args):
    normalize_args("Parse TLS record", args)
    raw, _ = _auto_packet_bytes(data)
    if len(raw) < 5:
        raise ValueError("TLS record must be at least 5 bytes")
    off = 0
    rec_num = 0
    lines = []
    while off + 5 <= len(raw):
        rec_num += 1
        ctype = raw[off]
        ver = struct.unpack_from(">H", raw, off + 1)[0]
        rlen = struct.unpack_from(">H", raw, off + 3)[0]
        frag = raw[off + 5:off + 5 + rlen]
        off += 5 + rlen
        lines.append(f"=== TLS Record {rec_num} ===")
        lines.append(f"Content Type: {TLS_CONTENT_TYPES.get(ctype, f'Unknown ({ctype})')} ({ctype})")
        lines.append(f"Version:      {TLS_VERSIONS.get(ver, f'0x{ver:04x}')} (0x{ver:04x})")
        lines.append(f"Length:       {rlen} bytes")
        if ctype == 22 and len(frag) >= 4:
            hs_type = frag[0]
            hs_len = (frag[1] << 16) | (frag[2] << 8) | frag[3]
            lines.append(f"Handshake:    {TLS_HS_TYPES.get(hs_type, f'Type {hs_type}')} ({hs_len} bytes)")
            if hs_type in (1, 2) and len(frag) >= 4 + 34:
                info = _parse_tls_hello_body(hs_type, frag[4:4 + hs_len])
                lines.append(f"  Hello Version: 0x{info['version']:04x} ({TLS_VERSIONS.get(info['version'], 'Unknown')})")
                lines.append(f"  Random:        {info['random'].hex()}")
                lines.append(f"  Session ID:    {info['session_id'].hex() or '(empty)'}")
                lines.append(f"  Cipher Suites: {', '.join(f'0x{c:04x}' for c in info['ciphers'])}")
                if info["extensions"]:
                    ext_strs = [f"{TLS_EXT_NAMES.get(et, f'0x{et:04x}')}(0x{et:04x})" for et, _ in info["extensions"]]
                    lines.append(f"  Extensions:    {', '.join(ext_strs)}")
                    for et, ed in info["extensions"]:
                        if et == 0:
                            lines.append(f"    SNI: {', '.join(_extract_tls_sni(ed))}")
                        elif et == 0x0010:
                            lines.append(f"    ALPN: {', '.join(_extract_tls_alpn(ed))}")
        else:
            lines.append(f"Payload:      {frag[:48].hex()}{'...' if len(frag) > 48 else ''}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# JA3 / JA3S / JA4 / JA4S / HASSH Fingerprints
# ---------------------------------------------------------------------------

def _ja3_compute(raw):
    _, body = _extract_handshake_payload(raw, 1)
    info = _parse_tls_hello_body(1, body)
    ciphers = [str(c) for c in info["ciphers"] if not _is_grease(c)]
    exts = [str(et) for et, _ in info["extensions"] if not _is_grease(et)]
    groups = []
    pfs = []
    for et, ed in info["extensions"]:
        if et == 0x000A and len(ed) >= 2:
            glen = struct.unpack_from(">H", ed, 0)[0]
            for i in range(2, min(len(ed), 2 + glen), 2):
                if i + 2 <= len(ed):
                    g = struct.unpack_from(">H", ed, i)[0]
                    if not _is_grease(g):
                        groups.append(str(g))
        elif et == 0x000B and len(ed) >= 1:
            plen = ed[0]
            pfs = [str(b) for b in ed[1:1 + plen]]
    ja3_str = f"{info['version']},{'-'.join(ciphers)},{'-'.join(exts)},{'-'.join(groups)},{'-'.join(pfs)}"
    return ja3_str, hashlib.md5(ja3_str.encode("ascii")).hexdigest()


def _ja3_format(out_fmt, label, ja3_str):
    digest = hashlib.md5(ja3_str.encode("ascii")).hexdigest()
    ofmt = str(out_fmt)
    if ofmt == f"{label} string":
        return ja3_str
    if ofmt == "Full details":
        return f"{label} Digest: {digest}\n{label} String: {ja3_str}"
    return digest


@register("JA3 Fingerprint")
def ja3_fingerprint(data, args):
    in_fmt, out_fmt = normalize_args("JA3 Fingerprint", args)
    ja3_str, _ = _ja3_compute(_decode_fmt(data, in_fmt))
    return _ja3_format(out_fmt, "JA3", ja3_str)


@register("JA3S Fingerprint")
def ja3s_fingerprint(data, args):
    in_fmt, out_fmt = normalize_args("JA3S Fingerprint", args)
    raw = _decode_fmt(data, in_fmt)
    _, body = _extract_handshake_payload(raw, 2)
    info = _parse_tls_hello_body(2, body)
    cipher = info["ciphers"][0] if info["ciphers"] else 0
    exts = [str(et) for et, _ in info["extensions"] if not _is_grease(et)]
    return _ja3_format(out_fmt, "JA3S", f"{info['version']},{cipher},{'-'.join(exts)}")


def _ja4_tls_ver(ver_code):
    return {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3", 0x0200: "s2"}.get(ver_code, "00")


def _ja4_alpn(exts):
    for et, ed in exts:
        if et == 0x0010:
            protos = _extract_tls_alpn(ed)
            if protos and protos[0]:
                p = protos[0]
                c0, c1 = p[0], p[-1]
                if not c0.isalnum():
                    c0 = f"{ord(c0):02x}"[0]
                if not c1.isalnum():
                    c1 = f"{ord(c1):02x}"[-1]
                return c0 + c1
    return "00"


@register("JA4 Fingerprint")
def ja4_fingerprint(data, args):
    in_fmt, out_fmt = normalize_args("JA4 Fingerprint", args)
    raw = _decode_fmt(data, in_fmt)
    _, body = _extract_handshake_payload(raw, 1)
    info = _parse_tls_hello_body(1, body)

    ver_code = info["version"]
    has_sni = False
    sig_algs = []
    for et, ed in info["extensions"]:
        if et == 0x002B and len(ed) >= 3:  # supported_versions
            vlen = ed[0]
            vers = [struct.unpack_from(">H", ed, i)[0] for i in range(1, min(len(ed), 1 + vlen), 2) if not _is_grease(struct.unpack_from(">H", ed, i)[0])]
            if vers:
                ver_code = max(vers)
        elif et == 0x0000 and _extract_tls_sni(ed):
            has_sni = True
        elif et == 0x000D and len(ed) >= 2:
            slen = struct.unpack_from(">H", ed, 0)[0]
            for i in range(2, min(len(ed), 2 + slen), 2):
                if i + 2 <= len(ed):
                    sig_algs.append(f"{struct.unpack_from('>H', ed, i)[0]:04x}")

    ciphers_orig = [f"{c:04x}" for c in info["ciphers"] if not _is_grease(c)]
    ciphers_sorted = sorted(ciphers_orig)
    exts_all = [et for et, _ in info["extensions"] if not _is_grease(et)]
    exts_orig = [f"{et:04x}" for et in exts_all if et not in (0x0000, 0x0010)]
    exts_sorted = sorted(exts_orig)

    ja4_a = f"t{_ja4_tls_ver(ver_code)}{'d' if has_sni else 'i'}{min(99, len(ciphers_orig)):02d}{min(99, len(exts_all)):02d}{_ja4_alpn(info['extensions'])}"

    b_sorted = ",".join(ciphers_sorted)
    b_orig = ",".join(ciphers_orig)
    c_sorted = ",".join(exts_sorted) + (("_" + ",".join(sig_algs)) if sig_algs else "")
    c_orig = ",".join(exts_orig) + (("_" + ",".join(sig_algs)) if sig_algs else "")

    hb_sorted = hashlib.sha256(b_sorted.encode("ascii")).hexdigest()[:12] if b_sorted else "000000000000"
    hb_orig = hashlib.sha256(b_orig.encode("ascii")).hexdigest()[:12] if b_orig else "000000000000"
    hc_sorted = hashlib.sha256(c_sorted.encode("ascii")).hexdigest()[:12] if c_sorted else "000000000000"
    hc_orig = hashlib.sha256(c_orig.encode("ascii")).hexdigest()[:12] if c_orig else "000000000000"

    ja4 = f"{ja4_a}_{hb_sorted}_{hc_sorted}"
    ja4_orig = f"{ja4_a}_{hb_orig}_{hc_orig}"
    ja4_raw = f"{ja4_a}_{b_sorted}_{c_sorted}"
    ja4_raw_orig = f"{ja4_a}_{b_orig}_{c_orig}"

    ofmt = str(out_fmt)
    if ofmt == "JA4 Original Rendering":
        return ja4_orig
    if ofmt == "JA4 Raw":
        return ja4_raw
    if ofmt == "JA4 Raw Original Rendering":
        return ja4_raw_orig
    if ofmt == "All":
        return f"JA4: {ja4}\nJA4_o: {ja4_orig}\nJA4_r: {ja4_raw}\nJA4_ro: {ja4_raw_orig}"
    return ja4


@register("JA4Server Fingerprint")
def ja4_server_fingerprint(data, args):
    in_fmt, out_fmt = normalize_args("JA4Server Fingerprint", args)
    raw = _decode_fmt(data, in_fmt)
    _, body = _extract_handshake_payload(raw, 2)
    info = _parse_tls_hello_body(2, body)

    ver_code = info["version"]
    for et, ed in info["extensions"]:
        if et == 0x002B and len(ed) >= 2:
            ver_code = struct.unpack_from(">H", ed, 0)[0]

    exts = [f"{et:04x}" for et, _ in info["extensions"] if not _is_grease(et)]
    cipher_hex = f"{info['ciphers'][0]:04x}" if info["ciphers"] else "0000"
    ja4s_a = f"t{_ja4_tls_ver(ver_code)}{min(99, len(exts)):02d}{_ja4_alpn(info['extensions'])}"
    ja4s_c = ",".join(exts)
    hc = hashlib.sha256(ja4s_c.encode("ascii")).hexdigest()[:12] if ja4s_c else "000000000000"
    ja4s = f"{ja4s_a}_{cipher_hex}_{hc}"
    ja4s_raw = f"{ja4s_a}_{cipher_hex}_{ja4s_c}"

    ofmt = str(out_fmt)
    if ofmt == "JA4S Raw":
        return ja4s_raw
    if ofmt == "Both":
        return f"JA4S: {ja4s}\nJA4S Raw: {ja4s_raw}"
    return ja4s


def _parse_ssh_kexinit(raw):
    off = 0
    if len(raw) >= 6 and raw[0] != 0x14:
        # Try SSH Binary Packet header: 4B packet_len + 1B padding_len + 1B msg_code
        if raw[5] == 0x14:
            off = 5
    if off >= len(raw) or raw[off] != 0x14:
        raise ValueError("Expected SSH_MSG_KEXINIT (0x14)")
    off += 1 + 16  # skip msg code + 16B cookie
    names = []
    for _ in range(10):
        if off + 4 > len(raw):
            break
        ln = struct.unpack_from(">I", raw, off)[0]
        off += 4
        names.append(raw[off:off + ln].decode("ascii", "replace"))
        off += ln
    while len(names) < 10:
        names.append("")
    return names


def _hassh_fp(data, args, op_name, idxs, label):
    in_fmt, out_fmt = normalize_args(op_name, args)
    nl = _parse_ssh_kexinit(_decode_fmt(data, in_fmt))
    hassh_str = ";".join(nl[i] for i in idxs)
    digest = hashlib.md5(hassh_str.encode("ascii")).hexdigest()
    ofmt = str(out_fmt)
    if ofmt == "HASSH algorithms string":
        return hassh_str
    if ofmt == "Full details":
        return f"{label}: {digest}\nAlgorithms: {hassh_str}"
    return digest


@register("HASSH Client Fingerprint")
def hassh_client_fingerprint(data, args):
    return _hassh_fp(data, args, "HASSH Client Fingerprint", (0, 2, 4, 6), "HASSH")


@register("HASSH Server Fingerprint")
def hassh_server_fingerprint(data, args):
    return _hassh_fp(data, args, "HASSH Server Fingerprint", (0, 3, 5, 7), "HASSH Server")


# ---------------------------------------------------------------------------
# URI & User Agent Parsers
# ---------------------------------------------------------------------------

@register("Parse URI")
def parse_uri(data, args):
    normalize_args("Parse URI", args)
    s = str(data).strip()
    if not s:
        return ""
    p = urllib.parse.urlparse(s)
    lines = []
    if p.scheme:
        lines.append(f"Protocol: {p.scheme}")
    if p.username or p.password:
        lines.append(f"Auth:     {p.username or ''}:{p.password or ''}")
    if p.hostname:
        lines.append(f"Hostname: {p.hostname}")
    if p.port:
        lines.append(f"Port:     {p.port}")
    if p.path:
        lines.append(f"Path:     {p.path}")
    if p.params:
        lines.append(f"Params:   {p.params}")
    if p.query:
        lines.append("Arguments:")
        for k, v in urllib.parse.parse_qsl(p.query, keep_blank_values=True):
            lines.append(f"  {k} = {v}")
    if p.fragment:
        lines.append(f"Hash:     #{p.fragment}")
    return "\n".join(lines)


@register("Parse User Agent")
def parse_user_agent(data, args):
    normalize_args("Parse User Agent", args)
    ua = str(data).strip()
    if not ua:
        return ""

    # Browser detection
    browser = "Unknown"
    for pat, name in [
        (r"Edg(?:e|A|iOS)?/([\d.]+)", "Edge"),
        (r"(?:OPR|Opera)/([\d.]+)", "Opera"),
        (r"SamsungBrowser/([\d.]+)", "Samsung Internet"),
        (r"Chrome/([\d.]+)", "Chrome"),
        (r"CriOS/([\d.]+)", "Chrome (iOS)"),
        (r"Firefox/([\d.]+)", "Firefox"),
        (r"FxiOS/([\d.]+)", "Firefox (iOS)"),
        (r"Version/([\d.]+).*Safari/", "Safari"),
        (r"MSIE ([\d.]+)", "Internet Explorer"),
        (r"Trident/.*rv:([\d.]+)", "Internet Explorer"),
        (r"curl/([\d.]+)", "curl"),
        (r"Python-urllib/([\d.]+)", "Python-urllib"),
        (r"python-requests/([\d.]+)", "python-requests"),
    ]:
        m = re.search(pat, ua)
        if m:
            browser = f"{name} {m.group(1)}"
            break

    # Engine
    engine = "Unknown"
    for pat, name in [
        (r"AppleWebKit/([\d.]+)", "WebKit" if "Chrome" not in ua and "Edg" not in ua else "Blink/WebKit"),
        (r"Gecko/([\d.]+)", "Gecko"),
        (r"Trident/([\d.]+)", "Trident"),
    ]:
        m = re.search(pat, ua)
        if m:
            engine = f"{name} ({m.group(1)})"
            break

    # OS
    os_name = "Unknown"
    win_map = {"10.0": "Windows 10/11", "6.3": "Windows 8.1", "6.2": "Windows 8", "6.1": "Windows 7", "6.0": "Windows Vista", "5.1": "Windows XP"}
    for pat, fmt_fn in (
        (r"Windows NT ([\d.]+)", lambda v: win_map.get(v, f"Windows NT {v}")),
        (r"Android ([\d.]+)", lambda v: f"Android {v}"),
        (r"(?:iPhone|iPad|iPod).*OS ([\d_]+)", lambda v: "iOS " + v.replace("_", ".")),
        (r"Mac OS X ([\d_.]+)", lambda v: "macOS " + v.replace("_", ".")),
    ):
        m_os = re.search(pat, ua)
        if m_os:
            os_name = fmt_fn(m_os.group(1))
            break
    else:
        if "Linux" in ua:
            os_name = "Linux"

    # Device type
    if re.search(r"bot|crawler|spider|slurp|googlebot|bingbot", ua, re.I):
        device = "Bot/Crawler"
    elif re.search(r"iPad|Tablet", ua, re.I):
        device = "Tablet"
    elif re.search(r"Mobile|iPhone|Android.*Mobile", ua, re.I):
        device = "Mobile"
    else:
        device = "Desktop"

    return "\n".join([
        f"Browser:     {browser}",
        f"Engine:      {engine}",
        f"OS:          {os_name}",
        f"Device Type: {device}",
        f"Raw UA:      {ua}",
    ])


# ---------------------------------------------------------------------------
# VarInt & Protobuf (wire types 0, 1, 2, 5 + .proto schema support)
# ---------------------------------------------------------------------------

def _varint_encode_int(n):
    n = int(n)
    if n < 0:
        n &= (1 << 64) - 1
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _varint_decode_bytes(buf, off=0):
    val = 0
    shift = 0
    while off < len(buf):
        b = buf[off]
        off += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, off
        shift += 7
        if shift > 70:
            raise ValueError("VarInt overflow")
    raise ValueError("Truncated VarInt")


@register("VarInt Encode")
def varint_encode(data, args):
    normalize_args("VarInt Encode", args)
    s = str(data).strip()
    if not s:
        return ""
    val = int(s, 0)
    return bytes_to_str(_varint_encode_int(val))


@register("VarInt Decode")
def varint_decode(data, args):
    normalize_args("VarInt Decode", args)
    if not data:
        return ""
    b = latin1_bytes(data) if isinstance(data, str) else bytes(data)
    val, _ = _varint_decode_bytes(b, 0)
    return str(val)


def _zigzag_decode(n):
    return (n >> 1) ^ -(n & 1)


def _zigzag_encode(n):
    return (n << 1) ^ (n >> 63) if n < 0 else (n << 1)


def _parse_proto_schema(schema_text):
    """Minimal .proto parser returning (messages_dict, enums_dict, root_msg_name)."""
    text = re.sub(r"//.*?$|/\*.*?\*/", "", str(schema_text or ""), flags=re.M | re.S)
    messages = {}
    enums = {}
    top_msgs = []

    def _parse_block(pos, prefix=""):
        fields = {}
        while pos < len(text):
            while pos < len(text) and text[pos].isspace():
                pos += 1
            if pos >= len(text) or text[pos] == "}":
                return fields, pos + 1
            if text.startswith("message ", pos):
                m = re.match(r"message\s+(\w+)\s*\{", text[pos:])
                if m:
                    mname = f"{prefix}{m.group(1)}"
                    if not prefix:
                        top_msgs.append(mname)
                    sub_fields, pos = _parse_block(pos + m.end(), mname + ".")
                    messages[mname] = sub_fields
                    messages[m.group(1)] = sub_fields
                    continue
            if text.startswith("enum ", pos):
                m = re.match(r"enum\s+(\w+)\s*\{([^}]*)\}", text[pos:], re.S)
                if m:
                    ename = m.group(1)
                    ev = {}
                    for em in re.finditer(r"(\w+)\s*=\s*(-?\d+)\s*;", m.group(2)):
                        ev[int(em.group(2))] = em.group(1)
                        ev[em.group(1)] = int(em.group(2))
                    enums[f"{prefix}{ename}"] = ev
                    enums[ename] = ev
                    pos += m.end()
                    continue
            semi = text.find(";", pos)
            brace = text.find("{", pos)
            if brace != -1 and (semi == -1 or brace < semi):
                # oneof or unknown block
                hdr = text[pos:brace].strip()
                sub_f, pos = _parse_block(brace + 1, prefix)
                if hdr.startswith("oneof "):
                    fields.update(sub_f)
                continue
            if semi == -1:
                break
            stmt = text[pos:semi].strip()
            pos = semi + 1
            fm = re.match(r"^(?:(repeated|optional|required)\s+)?([\w.<>,\s]+?)\s+(\w+)\s*=\s*(\d+)", stmt)
            if fm:
                label = fm.group(1) or "optional"
                ftype = fm.group(2).strip()
                fname = fm.group(3)
                fnum = int(fm.group(4))
                fields[fnum] = {"label": label, "type": ftype, "name": fname, "num": fnum}
        return fields, pos

    _parse_block(0)
    referenced = {spec["type"] for fdict in messages.values() for spec in fdict.values()}
    root_msg = next((m for m in top_msgs if m not in referenced), top_msgs[0] if top_msgs else None)
    return messages, enums, root_msg


def _pb_parse_raw_fields(buf):
    fields = []
    off = 0
    n = len(buf)
    while off < n:
        tag, off = _varint_decode_bytes(buf, off)
        fnum = tag >> 3
        wtype = tag & 0x07
        if fnum == 0:
            raise ValueError("Invalid protobuf field number 0")
        if wtype == 0:
            val, off = _varint_decode_bytes(buf, off)
        elif wtype == 1:
            if off + 8 > n:
                raise ValueError("Truncated 64-bit protobuf field")
            val = buf[off:off + 8]
            off += 8
        elif wtype == 2:
            ln, off = _varint_decode_bytes(buf, off)
            if off + ln > n:
                raise ValueError("Truncated length-delimited protobuf field")
            val = buf[off:off + ln]
            off += ln
        elif wtype == 5:
            if off + 4 > n:
                raise ValueError("Truncated 32-bit protobuf field")
            val = buf[off:off + 4]
            off += 4
        else:
            raise ValueError(f"Unsupported protobuf wire type: {wtype}")
        fields.append((fnum, wtype, val))
    return fields


def _pb_decode_msg(buf, msg_fields, messages, enums, show_unknown, show_types):
    raw_fields = _pb_parse_raw_fields(buf)
    out = {}
    for fnum, wtype, val in raw_fields:
        spec = msg_fields.get(fnum) if msg_fields else None
        if spec is None and msg_fields is not None and not show_unknown:
            continue
        key = spec["name"] if spec else str(fnum)
        ftype = spec["type"] if spec else None
        if show_types:
            key = f"{key} ({ftype or f'wiretype {wtype}'})"

        decoded = None
        if wtype == 0:
            if ftype == "bool":
                decoded = bool(val)
            elif ftype in ("sint32", "sint64"):
                decoded = _zigzag_decode(val)
            elif ftype in ("int32", "int64"):
                if ftype == "int32" and val & 0x80000000:
                    decoded = (val & 0xFFFFFFFF) - 0x100000000
                elif val & (1 << 63):
                    decoded = val - (1 << 64)
                else:
                    decoded = val
            elif ftype in enums:
                decoded = enums[ftype].get(val, val)
            else:
                decoded = val
        elif wtype == 1:
            if ftype == "double":
                decoded = struct.unpack("<d", val)[0]
            elif ftype == "sfixed64":
                decoded = struct.unpack("<q", val)[0]
            else:
                decoded = struct.unpack("<Q", val)[0]
        elif wtype == 5:
            if ftype == "float":
                decoded = struct.unpack("<f", val)[0]
            elif ftype == "sfixed32":
                decoded = struct.unpack("<i", val)[0]
            else:
                decoded = struct.unpack("<I", val)[0]
        elif wtype == 2:
            if ftype in messages:
                decoded = _pb_decode_msg(val, messages[ftype], messages, enums, show_unknown, show_types)
            elif ftype == "string":
                decoded = val.decode("utf-8", "replace")
            elif ftype == "bytes":
                decoded = val.hex()
            else:
                # Schema-less heuristic: try nested protobuf if non-empty and parses cleanly, else UTF-8, else hex
                parsed_nested = None
                if val and len(val) >= 2:
                    try:
                        sub = _pb_decode_msg(val, None, messages, enums, show_unknown, show_types)
                        if sub and all(isinstance(k.split()[0], str) and int(k.split()[0]) < 10000 for k in sub):
                            parsed_nested = sub
                    except Exception:
                        parsed_nested = None
                if parsed_nested is not None:
                    decoded = parsed_nested
                else:
                    try:
                        s = val.decode("utf-8")
                        if all(ch.isprintable() or ch in "\r\n\t" for ch in s):
                            decoded = s
                        else:
                            decoded = val.hex()
                    except UnicodeDecodeError:
                        decoded = val.hex()

        is_rep = (spec and spec["label"] == "repeated")
        if key in out:
            if not isinstance(out[key], list):
                out[key] = [out[key]]
            out[key].append(decoded)
        elif is_rep:
            out[key] = [decoded]
        else:
            out[key] = decoded
    return out


def _pb_input_bytes(data):
    if isinstance(data, (bytes, bytearray)):
        return bytes(data)
    s = str(data)
    if any(ord(c) > 255 for c in s):
        return s.encode("utf-8")
    cand1 = latin1_bytes(s)
    try:
        _pb_parse_raw_fields(cand1)
        return cand1
    except Exception:
        pass
    cand2 = s.encode("utf-8")
    try:
        _pb_parse_raw_fields(cand2)
        return cand2
    except Exception:
        pass
    st = re.sub(r"\s+", "", s)
    if len(st) >= 4 and len(st) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", st):
        return bytes.fromhex(st)
    return cand1


@register("Protobuf Decode")
def protobuf_decode(data, args):
    schema, show_unknown, show_types = normalize_args("Protobuf Decode", args)
    if not data:
        return "{}"
    raw = _pb_input_bytes(data)
    messages, enums, root_msg = _parse_proto_schema(schema)
    msg_fields = messages.get(root_msg) if root_msg else None
    decoded = _pb_decode_msg(raw, msg_fields, messages, enums, bool(show_unknown), bool(show_types))
    return json.dumps(decoded, indent=2)


def _pb_encode_value(fnum, ftype, val, messages, enums):
    if ftype in messages and isinstance(val, dict):
        sub = _pb_encode_msg(val, messages[ftype], messages, enums)
        return _varint_encode_int((fnum << 3) | 2) + _varint_encode_int(len(sub)) + sub
    if ftype == "string":
        b = str(val).encode("utf-8")
        return _varint_encode_int((fnum << 3) | 2) + _varint_encode_int(len(b)) + b
    if ftype == "bytes":
        b = hex_to_bytes(val) if isinstance(val, str) and re.fullmatch(r"[0-9a-fA-F\s]+", val) else to_bytes(val)
        return _varint_encode_int((fnum << 3) | 2) + _varint_encode_int(len(b)) + b
    if ftype == "bool":
        return _varint_encode_int((fnum << 3) | 0) + _varint_encode_int(1 if val else 0)
    if ftype in ("sint32", "sint64"):
        return _varint_encode_int((fnum << 3) | 0) + _varint_encode_int(_zigzag_encode(int(val)))
    if ftype == "double":
        return _varint_encode_int((fnum << 3) | 1) + struct.pack("<d", float(val))
    if ftype == "fixed64":
        return _varint_encode_int((fnum << 3) | 1) + struct.pack("<Q", int(val))
    if ftype == "sfixed64":
        return _varint_encode_int((fnum << 3) | 1) + struct.pack("<q", int(val))
    if ftype == "float":
        return _varint_encode_int((fnum << 3) | 5) + struct.pack("<f", float(val))
    if ftype == "fixed32":
        return _varint_encode_int((fnum << 3) | 5) + struct.pack("<I", int(val))
    if ftype == "sfixed32":
        return _varint_encode_int((fnum << 3) | 5) + struct.pack("<i", int(val))
    if ftype in enums and isinstance(val, str):
        val = enums[ftype].get(val, 0)
    if ftype in ("int32", "int64", "uint32", "uint64") or ftype in enums:
        return _varint_encode_int((fnum << 3) | 0) + _varint_encode_int(int(val))
    # Fallback schema-less inference
    if isinstance(val, bool):
        return _varint_encode_int((fnum << 3) | 0) + _varint_encode_int(1 if val else 0)
    if isinstance(val, int):
        return _varint_encode_int((fnum << 3) | 0) + _varint_encode_int(val)
    if isinstance(val, float):
        return _varint_encode_int((fnum << 3) | 1) + struct.pack("<d", val)
    if isinstance(val, dict):
        sub = _pb_encode_msg(val, None, messages, enums)
        return _varint_encode_int((fnum << 3) | 2) + _varint_encode_int(len(sub)) + sub
    b = str(val).encode("utf-8")
    return _varint_encode_int((fnum << 3) | 2) + _varint_encode_int(len(b)) + b


def _pb_encode_msg(obj, msg_fields, messages, enums):
    by_name = {spec["name"]: spec for spec in msg_fields.values()} if msg_fields else {}
    out = bytearray()
    for k, v in obj.items():
        if k in by_name:
            spec = by_name[k]
            fnum, ftype = spec["num"], spec["type"]
        elif str(k).isdigit():
            fnum, ftype = int(k), None
        else:
            continue
        vals = v if isinstance(v, list) else [v]
        for item in vals:
            out.extend(_pb_encode_value(fnum, ftype, item, messages, enums))
    return bytes(out)


@register("Protobuf Encode")
def protobuf_encode(data, args):
    schema = normalize_args("Protobuf Encode", args)[0]
    s = str(data).strip()
    if not s:
        return ""
    obj = json.loads(s)
    messages, enums, root_msg = _parse_proto_schema(schema)
    msg_fields = messages.get(root_msg) if root_msg else None
    raw = _pb_encode_msg(obj, msg_fields, messages, enums)
    return bytes_to_str(raw)


# ---------------------------------------------------------------------------
# MAC Formatting, NetBIOS Name, Defang / Fang
# ---------------------------------------------------------------------------

@register("Format MAC addresses")
def format_mac_addresses(data, args):
    out_case, no_delim, dash_delim, colon_delim, cisco_style, ipv6_id = normalize_args("Format MAC addresses", args)
    tokens = [t for t in re.split(r"[\s,]+", str(data).strip()) if t]
    out = []
    for tok in tokens:
        clean = re.sub(r"[^0-9a-fA-F]", "", tok).lower()
        if len(clean) != 12:
            out.append(tok)
            continue
        variants = []
        if no_delim:
            variants.append(clean)
        if dash_delim:
            variants.append("-".join(clean[i:i + 2] for i in range(0, 12, 2)))
        if colon_delim:
            variants.append(":".join(clean[i:i + 2] for i in range(0, 12, 2)))
        if cisco_style:
            variants.append(".".join(clean[i:i + 4] for i in range(0, 12, 4)))
        if ipv6_id:
            variants.append(_mac_to_eui64(clean))

        cased = []
        oc = str(out_case)
        for v in variants:
            if oc in ("Both", "Lower only"):
                cased.append(v.lower())
            if oc in ("Both", "Upper only"):
                cased.append(v.upper())
        out.extend(cased)
    return "\n".join(out)


@register("Encode NetBIOS Name")
def encode_netbios_name(data, args):
    offset = int(normalize_args("Encode NetBIOS Name", args)[0] or 65)
    b = to_bytes(data)
    out = []
    for byte in b:
        out.append(chr(((byte >> 4) & 0x0F) + offset))
        out.append(chr((byte & 0x0F) + offset))
    return "".join(out)


@register("Decode NetBIOS Name")
def decode_netbios_name(data, args):
    offset = int(normalize_args("Decode NetBIOS Name", args)[0] or 65)
    s = re.sub(r"\s+", "", str(data))
    out = bytearray()
    for i in range(0, len(s) - 1, 2):
        hi = (ord(s[i]) - offset) & 0x0F
        lo = (ord(s[i + 1]) - offset) & 0x0F
        out.append((hi << 4) | lo)
    return bytes_to_str(bytes(out))


def _defang_token(url, esc_dots, esc_http, esc_sep):
    if esc_http:
        url = re.sub(r"http", lambda m: "hxxp" if m.group(0).islower() else ("HXXP" if m.group(0).isupper() else "hXXp"), url, flags=re.I)
    if esc_sep:
        url = url.replace("://", "[://]")
    if esc_dots:
        url = url.replace(".", "[.]")
    return url


@register("Defang URL")
def defang_url(data, args):
    esc_dots, esc_http, esc_sep, process = normalize_args("Defang URL", args)
    s = str(data)
    if process == "Everything":
        return _defang_token(s, esc_dots, esc_http, esc_sep)
    if process == "Only full URLs":
        pat = r"https?://[^\s<>\"']+"
    else:  # Valid domains and full URLs
        pat = r"(?:https?://[^\s<>\"']+|\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}(?:/[^\s<>\"']*)?)"
    return re.sub(pat, lambda m: _defang_token(m.group(0), esc_dots, esc_http, esc_sep), s)


@register("Fang URL")
def fang_url(data, args):
    res_dots, res_http, res_sep = normalize_args("Fang URL", args)
    s = str(data)
    if res_dots:
        s = re.sub(r"\[\.\]|\(\.\)", ".", s)
    if res_http:
        s = re.sub(r"hxxp", "http", s, flags=re.I)
    if res_sep:
        s = s.replace("[://]", "://")
    return s


@register("Defang IP Addresses")
def defang_ip_addresses(data, args):
    normalize_args("Defang IP Addresses", args)
    s = str(data)
    # Defang IPv4 addresses
    s = re.sub(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b", r"\1[.]\2[.]\3[.]\4", s)
    # Defang IPv6 addresses (tokens containing at least two colons)
    def _defang_v6(m):
        tok = m.group(0)
        try:
            ipaddress.IPv6Address(tok)
            return tok.replace(":", "[:]")
        except ValueError:
            return tok
    s = re.sub(r"(?<![0-9a-fA-F:])[0-9a-fA-F:]{2,39}(?![0-9a-fA-F:])", _defang_v6, s)
    return s
