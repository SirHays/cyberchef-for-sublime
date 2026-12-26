"""Self-contained IEEE OUI / MA-M / MA-S MAC vendor resolver backed by bundled Wireshark manuf.gz."""
import collections
import gzip
import os
import re
import threading
import urllib.request

_DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "manuf.gz")
WIRESHARK_MANUF_URL = "https://www.wireshark.org/download/automated/data/manuf"

# Matches standard MACs: 00:11:22:33:44:55, 00-11-22-33-44-55, 0011.2233.4455
MAC_TEXT_RE = re.compile(
    r"(?<![0-9A-Fa-f:-])(?:"
    r"(?:[0-9A-Fa-f]{1,2}:){5}[0-9A-Fa-f]{1,2}"
    r"|(?:[0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2}"
    r"|[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}"
    r")(?![0-9A-Fa-f:-])"
)
_NON_HEX_RE = re.compile(r"[^0-9A-Fa-f]")


def _clean_prefix_hex(hex_part):
    for sep in (":", "-", "."):
        if sep in hex_part:
            octets = hex_part.split(sep)
            if len(octets) > 1 and all(1 <= len(o) <= 2 for o in octets):
                return "".join(o.zfill(2) if len(o) == 1 else o for o in octets)
            if sep == ".":
                return hex_part.replace(".", "")
            break
    return _NON_HEX_RE.sub("", hex_part)


class ManufDB:
    def __init__(self, gz_path=_DB_PATH):
        self.gz_path = gz_path
        self._lock = threading.Lock()
        self._loaded = False
        self._tables = {}  # mask_bits -> {masked_int: (short, full, prefix_str)}
        self._masks_desc = []
        self._entries = []  # [(prefix_display, short, full)]

    def ensure_loaded(self):
        if self._loaded:
            return
        with self._lock:
            if self._loaded:
                return
            self._load_unlocked()

    def _load_unlocked(self):
        tables = {}
        entries = []
        with gzip.open(self.gz_path, "rt", encoding="utf-8", errors="replace") as f:
            for raw_line in f:
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = [p.strip() for p in line.split("\t") if p.strip()]
                if len(parts) < 2:
                    parts = line.split(None, 2)
                if len(parts) < 2:
                    continue
                prefix_spec = parts[0]
                short_name = parts[1]
                full_name = parts[2] if len(parts) >= 3 else short_name

                if "/" in prefix_spec:
                    hex_part, mask_str = prefix_spec.split("/", 1)
                    mask_bits = int(mask_str)
                    clean_hex = _clean_prefix_hex(hex_part)
                else:
                    clean_hex = _clean_prefix_hex(prefix_spec)
                    mask_bits = len(clean_hex) * 4

                if not clean_hex or mask_bits <= 0 or mask_bits > 48:
                    continue
                val48 = int(clean_hex.ljust(12, "0")[:12], 16)
                key = val48 >> (48 - mask_bits)
                tables.setdefault(mask_bits, {})[key] = (short_name, full_name, prefix_spec)
                entries.append((prefix_spec, short_name, full_name, f"{short_name}\0{full_name}\0{prefix_spec}".lower(), clean_hex.lower()))

        self._tables = tables
        self._masks_desc = sorted(tables.keys(), reverse=True)
        self._entries = entries
        self._loaded = True

    def reload(self):
        with self._lock:
            self._loaded = False
            self._load_unlocked()

    def entry_count(self):
        self.ensure_loaded()
        return len(self._entries)

    @staticmethod
    def parse_mac(mac_str):
        """Parse MAC or OUI prefix into (val48, bits_available, normalized_display)."""
        s = str(mac_str).strip()
        if not s:
            raise ValueError("Empty MAC address")
        # Remove trailing /mask if user pasted an OUI/mask
        explicit_bits = None
        if "/" in s:
            s, m = s.split("/", 1)
            explicit_bits = int(m.strip())
        # Colon or hyphen octets (allow single-digit hex octets like 0:50:56:c0:0:8)
        if ":" in s or "-" in s:
            sep = ":" if ":" in s else "-"
            parts = s.split(sep)
            if 3 <= len(parts) <= 6 and all(re.fullmatch(r"[0-9A-Fa-f]{1,2}", p) for p in parts):
                hex_clean = "".join(p.zfill(2) for p in parts).upper()
            else:
                hex_clean = re.sub(r"[^0-9A-Fa-f]", "", s).upper()
        else:
            hex_clean = re.sub(r"[^0-9A-Fa-f]", "", s).upper()

        if len(hex_clean) < 6 or len(hex_clean) > 12:
            raise ValueError(f"Expected 6 to 12 hex digits, got {len(hex_clean)} in '{mac_str}'")

        bits_avail = explicit_bits if explicit_bits else len(hex_clean) * 4
        padded = hex_clean.ljust(12, "0")[:12]
        val48 = int(padded, 16)
        octets_disp = [hex_clean[i:i + 2] for i in range(0, (len(hex_clean) // 2) * 2, 2)]
        norm = ":".join(octets_disp)
        if len(hex_clean) % 2 == 1:
            norm += f":{hex_clean[-1]}0/{len(hex_clean)*4}"
        return val48, bits_avail, norm, hex_clean

    def lookup(self, mac_str):
        self.ensure_loaded()
        val48, bits_avail, norm, hex_clean = self.parse_mac(mac_str)
        first_byte = (val48 >> 40) & 0xFF
        is_multicast = bool(first_byte & 0x01)
        is_local = bool(first_byte & 0x02)

        special = None
        if bits_avail == 48 and val48 == 0xFFFFFFFFFFFF:
            special = ("Broadcast", "IEEE 802 Broadcast Address")
        elif hex_clean.startswith("3333"):
            special = ("IPv6mcast", "IPv6 Neighbor Discovery / Multicast (RFC 2464)")
        elif hex_clean.startswith("01005E") and ((val48 >> 23) & 1) == 0:
            special = ("IPv4mcast", "IPv4 Multicast (RFC 1112)")

        matched = None
        matched_mask = None
        for mask in self._masks_desc:
            if mask > bits_avail:
                continue
            key = val48 >> (48 - mask)
            hit = self._tables[mask].get(key)
            if hit:
                matched = hit
                matched_mask = mask
                break

        if matched:
            short_name, full_name, prefix_spec = matched
        elif special:
            short_name, full_name = special
            prefix_spec = norm
            matched_mask = bits_avail
        elif is_local and not is_multicast:
            short_name = "LocallyAdministered"
            full_name = "Locally Administered / Randomized MAC (no global OUI)"
            prefix_spec = "LAA (bit 1 set)"
            matched_mask = None
        else:
            short_name = "Unknown"
            full_name = "Unregistered / Unknown Vendor"
            prefix_spec = ":".join(hex_clean[i:i + 2] for i in range(0, 6, 2))
            matched_mask = None

        wireshark_fmt = norm
        if bits_avail == 48 and matched and short_name not in ("Unknown",):
            tail = ":".join(hex_clean[i:i + 2].lower() for i in range(6, 12, 2))
            wireshark_fmt = f"{short_name}_{tail}"

        return {
            "input": str(mac_str).strip(),
            "mac": norm,
            "short": short_name,
            "full": full_name,
            "prefix": prefix_spec,
            "mask": matched_mask,
            "wireshark": wireshark_fmt,
            "cast": "Broadcast" if val48 == 0xFFFFFFFFFFFF and bits_avail == 48 else ("Multicast" if is_multicast else "Unicast"),
            "scope": "Locally Administered (U/L=1)" if is_local else "Globally Unique (U/L=0)",
        }

    def annotate_text(self, text, mode="short"):
        """
        mode='short': '00:50:56:c0:00:08 (VMware)'
        mode='full':  '00:50:56:c0:00:08 (VMware, Inc.)'
        mode='wireshark': 'VMware_c0:00:08'
        """
        self.ensure_loaded()

        def _repl(m):
            raw = m.group(0)
            end_pos = m.end()
            # Avoid double annotation if immediately followed by ' (Vendor)'
            after = text[end_pos:end_pos + 64]
            try:
                info = self.lookup(raw)
            except ValueError:
                return raw
            if mode == "wireshark":
                return info["wireshark"]
            label = info["full"] if mode == "full" else info["short"]
            if after.startswith(f" ({label})") or after.startswith(f" [{label}]"):
                return raw
            return f"{raw} ({label})"

        return MAC_TEXT_RE.sub(_repl, text)

    def extract_report(self, text):
        self.ensure_loaded()
        matches = MAC_TEXT_RE.findall(text)
        if not matches:
            return "No MAC addresses found in text."
        counts = collections.Counter()
        infos = {}
        order = []
        for raw in matches:
            try:
                info = self.lookup(raw)
            except ValueError:
                continue
            key = info["mac"]
            counts[key] += 1
            if key not in infos:
                infos[key] = info
                order.append(key)

        lines = [
            f"MAC Vendor Resolution Report ({len(matches)} total, {len(order)} unique)",
            "=" * 92,
            f"{'MAC Address':<19} {'Count':>5}  {'Wireshark Name':<24} {'Prefix':<18} {'Vendor'}",
            "-" * 92,
        ]
        for key in order:
            inf = infos[key]
            lines.append(
                f"{inf['mac']:<19} {counts[key]:>5}  {inf['wireshark']:<24} {inf['prefix']:<18} {inf['full']}"
            )
        return "\n".join(lines)

    def search_vendors(self, query, limit=150):
        self.ensure_loaded()
        q = str(query).strip().lower()
        q_hex = _NON_HEX_RE.sub("", q)
        check_hex = len(q_hex) >= 4
        results = []
        for prefix_spec, short_name, full_name, search_l, hex_l in self._entries:
            if not q or q in search_l or (check_hex and q_hex in hex_l):
                results.append((prefix_spec, short_name, full_name))
                if len(results) >= limit:
                    break
        return results

    def update_from_wireshark(self, timeout=20):
        req = urllib.request.Request(
            WIRESHARK_MANUF_URL,
            headers={"User-Agent": "SublimeText-Manuf-Plugin/1.0"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
        if b"00:00:00" not in raw or len(raw) < 100000:
            raise ValueError("Downloaded data does not look like a valid Wireshark manuf database")
        tmp_path = self.gz_path + ".tmp"
        try:
            with open(tmp_path, "wb") as raw_f:
                with gzip.GzipFile(filename="", mode="wb", fileobj=raw_f, compresslevel=9, mtime=0) as f:
                    f.write(raw)
            os.replace(tmp_path, self.gz_path)
        except Exception:
            if os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
            raise
        self.reload()
        return self.entry_count()


DB = ManufDB()
