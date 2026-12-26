"""Pure-Python WW2 rotor and teleprinter cipher machines and cryptanalysis operations for CyberChef."""
import re

from .core import META, normalize_args, register

_ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
_DIGITS = "0123456789"

# ---------------------------------------------------------------------------
# Shared rotor / reflector / plugboard helpers
# ---------------------------------------------------------------------------


def _resolve_meta_option(op_name, arg_idx, val):
    """If `val` matches an option name in META for `op_name`, return its underlying value."""
    s = "" if val is None else str(val).strip()
    info = META.get(op_name)
    if not info:
        return s
    args_spec = info.get("args", [])
    if not (0 <= arg_idx < len(args_spec)):
        return s
    choices = args_spec[arg_idx].get("value")
    if isinstance(choices, list):
        for item in choices:
            if isinstance(item, dict) and item.get("name") == s:
                return str(item.get("value", s))
    return s


def _invert_perm(fwd):
    inv = [0] * len(fwd)
    for i, out in enumerate(fwd):
        inv[out] = i
    return inv


def _parse_rotor(spec, op_name=None, arg_idx=None):
    """Parse a rotor spec `<WIRING>[<STEPPING_LETTERS]` into `(fwd, inv, step_set)`."""
    if op_name is not None and arg_idx is not None:
        spec = _resolve_meta_option(op_name, arg_idx, spec)
    raw = str(spec or "").strip()
    if "<" in raw:
        wiring_part, step_part = raw.split("<", 1)
    else:
        wiring_part, step_part = raw, ""
    letters = [ch for ch in wiring_part.upper() if ch in _ALPHA]
    if len(letters) != 26 or len(set(letters)) != 26:
        # Fill missing letters deterministically if user passed a partial custom string
        seen = []
        for ch in letters:
            if ch not in seen:
                seen.append(ch)
        for ch in _ALPHA:
            if ch not in seen:
                seen.append(ch)
        letters = seen[:26]
    fwd = [ord(ch) - 65 for ch in letters]
    steps = set(ord(ch) - 65 for ch in step_part.upper() if ch in _ALPHA)
    return fwd, _invert_perm(fwd), steps


def _reverse_wiring(fwd):
    """Turn a 26-letter rotor core around: `(25 - j) -> (25 - i)`."""
    rev_fwd = [0] * 26
    for i, j in enumerate(fwd):
        rev_fwd[25 - j] = 25 - i
    return rev_fwd, _invert_perm(rev_fwd)


def _parse_pairs_map(spec, op_name=None, arg_idx=None):
    """Parse space/comma-separated letter pairs `AB CD EF` into a 26-element reciprocal table."""
    if op_name is not None and arg_idx is not None:
        spec = _resolve_meta_option(op_name, arg_idx, spec)
    raw = str(spec or "").strip().upper()
    mapping = list(range(26))
    if not raw:
        return mapping
    compact = re.sub(r"[^A-Z]", "", raw)
    # Support 26-letter direct involution string if given without spaces
    if " " not in raw and "," not in raw and len(compact) == 26 and len(set(compact)) == 26:
        cand = [ord(ch) - 65 for ch in compact]
        if all(cand[cand[i]] == i for i in range(26)):
            return cand
    tokens = re.findall(r"[A-Z]{2}", raw)
    used = set()
    for pair in tokens:
        a = ord(pair[0]) - 65
        b = ord(pair[1]) - 65
        if a != b and a not in used and b not in used:
            mapping[a] = b
            mapping[b] = a
            used.add(a)
            used.add(b)
    return mapping


def _parse_typex_plugboard(spec):
    """Parse Typex input plugboard (26-letter permutation or Enigma-style pairs)."""
    raw = str(spec or "").strip().upper()
    if not raw:
        ident = list(range(26))
        return ident, ident
    compact = re.sub(r"[^A-Z]", "", raw)
    if " " not in raw and "," not in raw and len(compact) == 26 and len(set(compact)) == 26:
        fwd = [ord(ch) - 65 for ch in compact]
        return fwd, _invert_perm(fwd)
    m = _parse_pairs_map(raw)
    return m, m


def _letter_idx(val, default=0):
    s = str(val or "").strip().upper()
    if s and s[0] in _ALPHA:
        return ord(s[0]) - 65
    return default


def _rotor_pass(table, pos, ring, x):
    shift = (pos - ring) % 26
    return (table[(x + shift) % 26] - shift) % 26


def _step_three_rotors(rotors, pos):
    """Standard Enigma/Typex 3-stepping-rotor advance (with double-stepping on middle rotor)."""
    # rotors: [(fwd, inv, steps), ...] ordered [left, middle, right]; pos: [l, m, r]
    r_next = (pos[2] + 1) % 26
    r_triggers = r_next in rotors[2][2]
    m_at_notch = ((pos[1] + 1) % 26) in rotors[1][2]
    pos[2] = r_next
    if r_triggers or m_at_notch:
        pos[1] = (pos[1] + 1) % 26
        if m_at_notch:
            pos[0] = (pos[0] + 1) % 26


# ---------------------------------------------------------------------------
# Enigma
# ---------------------------------------------------------------------------


@register("Enigma")
def op_enigma(data, args):
    """Encipher/decipher with 3-rotor or 4-rotor WW2 Enigma."""
    a = normalize_args("Enigma", args)
    is_four = str(a[0]).strip().lower().startswith("4")

    r4 = _parse_rotor(a[1], "Enigma", 1)
    r4_ring, r4_pos = _letter_idx(a[2]), _letter_idx(a[3])

    rotors = [
        _parse_rotor(a[4], "Enigma", 4),
        _parse_rotor(a[7], "Enigma", 7),
        _parse_rotor(a[10], "Enigma", 10),
    ]
    rings = [_letter_idx(a[5]), _letter_idx(a[8]), _letter_idx(a[11])]
    pos = [_letter_idx(a[6]), _letter_idx(a[9]), _letter_idx(a[12])]

    reflector = _parse_pairs_map(a[13], "Enigma", 13)
    plugboard = _parse_pairs_map(a[14])
    strict = bool(a[15])

    out = []
    for ch in str(data):
        cu = ch.upper()
        if cu not in _ALPHA:
            if not strict:
                out.append(ch)
            continue

        _step_three_rotors(rotors, pos)

        c = plugboard[ord(cu) - 65]
        # Right -> Middle -> Left -> (4th) -> Reflector -> (4th) -> Left -> Middle -> Right
        for idx in (2, 1, 0):
            c = _rotor_pass(rotors[idx][0], pos[idx], rings[idx], c)
        if is_four:
            c = _rotor_pass(r4[0], r4_pos, r4_ring, c)
        c = reflector[c]
        if is_four:
            c = _rotor_pass(r4[1], r4_pos, r4_ring, c)
        for idx in (0, 1, 2):
            c = _rotor_pass(rotors[idx][1], pos[idx], rings[idx], c)
        c = plugboard[c]
        out.append(chr(c + 65))

    return "".join(out)


# ---------------------------------------------------------------------------
# Typex
# ---------------------------------------------------------------------------


@register("Typex")
def op_typex(data, args):
    """Encipher/decipher with WW2 Mark 22 Typex (5 rotors, 2 static)."""
    a = normalize_args("Typex", args)

    rotors = []
    rings = []
    pos = []
    for i in range(5):
        base = i * 4
        fwd, inv, steps = _parse_rotor(a[base], "Typex", base)
        if bool(a[base + 1]):
            fwd, inv = _reverse_wiring(fwd)
        rotors.append((fwd, inv, steps))
        rings.append(_letter_idx(a[base + 2]))
        pos.append(_letter_idx(a[base + 3]))

    reflector = _parse_pairs_map(a[20], "Typex", 20)
    plug_fwd, plug_inv = _parse_typex_plugboard(a[21])
    kbd_mode = str(a[22] or "None").strip()
    strict = bool(a[23])

    text = str(data)
    if kbd_mode == "Encrypt":
        text = text.replace(" ", "X")

    stepping_rotors = rotors[:3]
    stepping_pos = pos[:3]

    out = []
    for ch in text:
        cu = ch.upper()
        if cu not in _ALPHA:
            if not strict:
                out.append(ch)
            continue

        _step_three_rotors(stepping_rotors, stepping_pos)
        pos[0], pos[1], pos[2] = stepping_pos[0], stepping_pos[1], stepping_pos[2]

        c = plug_fwd[ord(cu) - 65]
        for idx in (4, 3, 2, 1, 0):
            c = _rotor_pass(rotors[idx][0], pos[idx], rings[idx], c)
        c = reflector[c]
        for idx in (0, 1, 2, 3, 4):
            c = _rotor_pass(rotors[idx][1], pos[idx], rings[idx], c)
        c = plug_inv[c]
        out.append(chr(c + 65))

    res = "".join(out)
    if kbd_mode == "Decrypt":
        res = res.replace("X", " ")
    return res


# ---------------------------------------------------------------------------
# ITA2 (Baudot) & Lorenz SZ40/42 + Colossus shared primitives
# ---------------------------------------------------------------------------

# Bit order: impulse 1..5 -> bits 4..0 (16, 8, 4, 2, 1)
_ITA2_LTRS = {
    0: None, 1: "T", 2: "\r", 3: "O", 4: " ", 5: "H", 6: "N", 7: "M",
    8: "\n", 9: "L", 10: "R", 11: "G", 12: "I", 13: "P", 14: "C", 15: "V",
    16: "E", 17: "Z", 18: "D", 19: "B", 20: "S", 21: "Y", 22: "F", 23: "X",
    24: "A", 25: "W", 26: "J", 27: "FIGS", 28: "U", 29: "Q", 30: "K", 31: "LTRS",
}

_ITA2_FIGS = {
    0: None, 1: "5", 2: "\r", 3: "9", 4: " ", 5: "#", 6: ",", 7: ".",
    8: "\n", 9: ")", 10: "4", 11: "&", 12: "8", 13: "0", 14: ":", 15: "=",
    16: "3", 17: "+", 18: "$", 19: "?", 20: "'", 21: "6", 22: "!", 23: "/",
    24: "-", 25: "2", 26: "'", 27: "FIGS", 28: "7", 29: "1", 30: "(", 31: "LTRS",
}

_CHAR_TO_LTRS = {v: k for k, v in _ITA2_LTRS.items() if v not in (None, "FIGS", "LTRS")}
_CHAR_TO_FIGS = {v: k for k, v in _ITA2_FIGS.items() if v not in (None, "FIGS", "LTRS")}

_FMT_589_CTRL = {0: "/", 2: "3", 4: "9", 8: "4", 27: "8", 31: "5"}
_FMT_PMP_CTRL = {0: "/", 2: "3", 4: ".", 8: "4", 27: "-", 31: "+"}


def _build_ita2_tables(fmt):
    ctrl = _FMT_PMP_CTRL if "+" in str(fmt) else _FMT_589_CTRL
    code_to_ch = {}
    ch_to_code = {}
    for code in range(32):
        ch = ctrl[code] if code in ctrl else _ITA2_LTRS[code]
        code_to_ch[code] = ch
        ch_to_code[ch] = code
    return code_to_ch, ch_to_code


def _encode_plaintext_ita2(text):
    codes = []
    figs = False
    for ch in str(text):
        cu = ch.upper()
        if cu in (" ", "\r", "\n"):
            codes.append(_CHAR_TO_LTRS[cu])
        elif cu in _CHAR_TO_LTRS:
            if figs:
                codes.append(31)
                figs = False
            codes.append(_CHAR_TO_LTRS[cu])
        elif cu in _CHAR_TO_FIGS:
            if not figs:
                codes.append(27)
                figs = True
            codes.append(_CHAR_TO_FIGS[cu])
    return codes


def _decode_plaintext_ita2(codes):
    out = []
    figs = False
    for c in codes:
        if c == 31:
            figs = False
        elif c == 27:
            figs = True
        elif c == 0:
            continue
        else:
            tbl = _ITA2_FIGS if figs else _ITA2_LTRS
            ch = tbl.get(c)
            if ch and ch not in ("FIGS", "LTRS"):
                out.append(ch)
    return "".join(out)


def _encode_ita2_chars(text, fmt):
    _, ch_to_code = _build_ita2_tables(fmt)
    # Also accept alternate control chars seamlessly
    alt_map = dict(ch_to_code)
    for k, v in _FMT_589_CTRL.items():
        alt_map.setdefault(v, k)
    for k, v in _FMT_PMP_CTRL.items():
        alt_map.setdefault(v, k)
    codes = []
    for ch in str(text):
        cu = ch.upper()
        if cu in alt_map:
            codes.append(alt_map[cu])
    return codes


def _decode_ita2_chars(codes, fmt):
    code_to_ch, _ = _build_ita2_tables(fmt)
    return "".join(code_to_ch[c & 31] for c in codes)


_LORENZ_WHEEL_LENGTHS = (43, 47, 51, 53, 59, 37, 61, 41, 31, 29, 26, 23)


def _kh_lugs_from_meta():
    args_spec = META["Lorenz"]["args"]
    return tuple(str(args_spec[19 + i]["value"]) for i in range(12))


def _lorenz_pattern_lugs(pattern_name, custom_args=None):
    name = str(pattern_name or "KH Pattern").strip()
    if name == "No Pattern":
        return tuple("." * n for n in _LORENZ_WHEEL_LENGTHS)
    if name == "Custom" and custom_args is not None:
        res = []
        for i, n in enumerate(_LORENZ_WHEEL_LENGTHS):
            s = "".join(c if c in ("x", ".") else "." for c in str(custom_args[i]).lower())
            s = (s + "." * n)[:n]
            res.append(s)
        return tuple(res)
    kh = _kh_lugs_from_meta()
    if name == "KH Pattern":
        return kh
    # Deterministic distinct cam patterns for ZMUG and BREAM (shared between Lorenz & Colossus)
    shift = 7 if name == "ZMUG Pattern" else 13
    step = 3 if name == "ZMUG Pattern" else 5
    out = []
    for s, n in zip(kh, _LORENZ_WHEEL_LENGTHS):
        out.append("".join(s[(i * step + shift) % n] for i in range(n)))
    return tuple(out)


def _lugs_to_bits(lug_str):
    return [1 if c.lower() == "x" else 0 for c in lug_str]


@register("Lorenz")
def op_lorenz(data, args):
    """Encipher/decipher with the WW2 Lorenz SZ40/SZ42 teleprinter cipher machine."""
    a = normalize_args("Lorenz", args)
    model = str(a[0] or "SZ40").strip()
    pattern = str(a[1] or "KH Pattern").strip()
    kt_schalter = bool(a[2])
    mode = str(a[3] or "Send").strip()
    in_type = str(a[4] or "Plaintext").strip()
    out_type = str(a[5] or "Plaintext").strip()
    ita2_fmt = str(a[6] or "5/8/9").strip()

    # Start positions (1-indexed -> 0-indexed)
    # args[7..11]=Psi1..5, args[12]=M37, args[13]=M61, args[14..18]=Chi1..5
    starts = [max(0, int(a[7 + i]) - 1) for i in range(12)]
    lugs = _lorenz_pattern_lugs(pattern, a[19:31])
    wheels = [_lugs_to_bits(s) for s in lugs]
    lens = [len(w) for w in wheels]
    pos = [starts[i] % lens[i] for i in range(12)]

    if mode == "Send" and in_type == "Plaintext":
        in_codes = _encode_plaintext_ita2(data)
    else:
        in_codes = _encode_ita2_chars(data, ita2_fmt)

    out_codes = []
    prev_p5 = 0
    for code in in_codes:
        psi_val = (
            (wheels[0][pos[0]] << 4)
            | (wheels[1][pos[1]] << 3)
            | (wheels[2][pos[2]] << 2)
            | (wheels[3][pos[3]] << 1)
            | wheels[4][pos[4]]
        )
        chi_val = (
            (wheels[7][pos[7]] << 4)
            | (wheels[8][pos[8]] << 3)
            | (wheels[9][pos[9]] << 2)
            | (wheels[10][pos[10]] << 1)
            | wheels[11][pos[11]]
        )
        out_code = code ^ psi_val ^ chi_val
        out_codes.append(out_code)

        # Plaintext bit 5 (LSB) for KT-Schalter limitation
        p_code = code if mode == "Send" else out_code
        curr_p5 = p_code & 1

        # Compute Psi drive before advancing wheels
        m37_cam = wheels[5][pos[5]]
        m61_cam = wheels[6][pos[6]]
        x2_cam = wheels[8][pos[8]]
        psi1_cam = wheels[0][pos[0]]

        psi_drive = m37_cam
        if model == "SZ42a":
            psi_drive |= x2_cam | (prev_p5 if kt_schalter else 0)
        elif model == "SZ42b":
            psi_drive |= x2_cam | psi1_cam | (prev_p5 if kt_schalter else 0)

        prev_p5 = curr_p5

        # Advance wheels
        for i in range(7, 12):  # Chi 1..5 always step
            pos[i] = (pos[i] + 1) % lens[i]
        if m61_cam:
            pos[5] = (pos[5] + 1) % lens[5]  # M37 steps on M61
        pos[6] = (pos[6] + 1) % lens[6]  # M61 always steps
        if psi_drive:
            for i in range(5):  # Psi 1..5 step together
                pos[i] = (pos[i] + 1) % lens[i]

    if mode == "Receive" and out_type == "Plaintext":
        return _decode_plaintext_ita2(out_codes)
    return _decode_ita2_chars(out_codes, ita2_fmt)


# ---------------------------------------------------------------------------
# SIGABA (ECM Mark II)
# ---------------------------------------------------------------------------

# 26 control outputs -> 10 index inputs (0..9)
_SIGABA_CTRL_TO_IDX = (
    0, 1, 1, 2, 2, 2, 3, 3, 3, 4, 4, 4, 5,
    5, 5, 6, 6, 6, 7, 7, 7, 8, 8, 8, 9, 9,
)
# 10 index outputs -> 5 cipher rotor step lines (0..4)
_SIGABA_IDX_TO_CIPHER = (0, 1, 2, 3, 4, 4, 3, 2, 1, 0)


def _parse_index_rotor(spec, op_name, arg_idx):
    spec = _resolve_meta_option(op_name, arg_idx, spec)
    digits = [int(ch) for ch in str(spec or "") if ch in _DIGITS]
    if len(digits) != 10 or len(set(digits)) != 10:
        seen = []
        for d in digits:
            if d not in seen:
                seen.append(d)
        for d in range(10):
            if d not in seen:
                seen.append(d)
        digits = seen[:10]
    return digits


@register("SIGABA")
def op_sigaba(data, args):
    """Encipher/decipher with the WW2 SIGABA (ECM Mark II) 15-rotor machine."""
    a = normalize_args("SIGABA", args)

    cipher_rotors = []
    cipher_pos = []
    for i in range(5):
        base = i * 3
        fwd, inv, _ = _parse_rotor(a[base], "SIGABA", base)
        if bool(a[base + 1]):
            fwd, inv = _reverse_wiring(fwd)
        cipher_rotors.append((fwd, inv))
        cipher_pos.append(_letter_idx(a[base + 2]))

    ctrl_rotors = []
    ctrl_pos = []
    for i in range(5):
        base = 15 + i * 3
        fwd, inv, _ = _parse_rotor(a[base], "SIGABA", base)
        if bool(a[base + 1]):
            fwd, inv = _reverse_wiring(fwd)
        ctrl_rotors.append((fwd, inv))
        ctrl_pos.append(_letter_idx(a[base + 2]))

    idx_rotors = []
    idx_pos = []
    for i in range(5):
        base = 30 + i * 2
        idx_rotors.append(_parse_index_rotor(a[base], "SIGABA", base))
        s = str(a[base + 1] or "0").strip()
        idx_pos.append(int(s[0]) if s and s[0] in _DIGITS else 0)

    decrypt = str(a[40] or "Encrypt").strip().lower() == "decrypt"

    out = []
    for ch in str(data):
        cu = ch.upper()
        if cu not in _ALPHA:
            out.append(ch)
            continue

        c = ord(cu) - 65
        if not decrypt:
            for i in range(5):
                c = _rotor_pass(cipher_rotors[i][0], cipher_pos[i], 0, c)
        else:
            for i in range(4, -1, -1):
                c = _rotor_pass(cipher_rotors[i][1], cipher_pos[i], 0, c)
        out.append(chr(c + 65))

        # Control/index bank drives cipher rotor stepping
        step_flags = [False] * 5
        for wire in (5, 6, 7, 8):  # F, G, H, I energized
            v = wire
            for i in range(5):
                v = _rotor_pass(ctrl_rotors[i][0], ctrl_pos[i], 0, v)
            iv = _SIGABA_CTRL_TO_IDX[v]
            for i in range(5):
                p = idx_pos[i]
                iv = (idx_rotors[i][(iv + p) % 10] - p) % 10
            step_flags[_SIGABA_IDX_TO_CIPHER[iv]] = True

        for i in range(5):
            if step_flags[i]:
                cipher_pos[i] = (cipher_pos[i] + 1) % 26

        # Advance middle 3 control rotors (odometer-style: 2=fast, 3=medium, 1=slow)
        ctrl_pos[2] = (ctrl_pos[2] + 1) % 26
        if ctrl_pos[2] == 15:  # passed 'O'
            ctrl_pos[3] = (ctrl_pos[3] + 1) % 26
            if ctrl_pos[3] == 15:
                ctrl_pos[1] = (ctrl_pos[1] + 1) % 26

    return "".join(out)


# ---------------------------------------------------------------------------
# Bombe & Multiple Bombe
# ---------------------------------------------------------------------------


def _build_bombe_menu(ct, crib):
    """Build adjacency list `{u: [(v, offset_k), ...]}` and find a short cycle if any."""
    adj = [[] for _ in range(26)]
    for k, (pc, cc) in enumerate(zip(crib, ct)):
        u = ord(pc) - 65
        v = ord(cc) - 65
        adj[u].append((v, k))
        adj[v].append((u, k))

    active = [u for u in range(26) if adj[u]]
    if not active:
        return adj, None, 0

    # Count independent loop closures (cycles = edges - vertices + components)
    visited = [False] * 26
    comps = 0
    for u in active:
        if not visited[u]:
            comps += 1
            stack = [u]
            visited[u] = True
            while stack:
                cur = stack.pop()
                for nxt, _ in adj[cur]:
                    if not visited[nxt]:
                        visited[nxt] = True
                        stack.append(nxt)
    loops = len(crib) - len(active) + comps

    # Find shortest cycles (up to 2) across the menu graph (if loops > 0) for fast pruning
    v0 = max(active, key=lambda u: len(adj[u]))
    best_cycles = []
    if loops > 0:
        cycles_by_start = {}
        for start in active:
            if len(adj[start]) < 2:
                continue
            found = []
            # BFS over simple paths (cur, kpath, visited_nodes) to find shortest cycles of any length <= 12
            queue = [(start, [], frozenset([start]))]
            steps = 0
            while queue and len(found) < 2 and steps < 2000:
                steps += 1
                cur, kpath, vis = queue.pop(0)
                if len(kpath) >= 12:
                    continue
                for nxt, k in adj[cur]:
                    if nxt == start and kpath:
                        if len(kpath) == 1 and k == kpath[0]:
                            continue
                        cand = [kk % 26 for kk in (kpath + [k])]
                        if cand not in found:
                            found.append(cand)
                        continue
                    if nxt not in vis:
                        queue.append((nxt, kpath + [k], vis | frozenset([nxt])))
            if found:
                cycles_by_start[start] = sorted(found, key=len)
        if cycles_by_start:
            v0 = min(
                cycles_by_start.keys(),
                key=lambda s: (len(cycles_by_start[s][0]), -len(cycles_by_start[s]), -len(adj[s])),
            )
            best_cycles = cycles_by_start[v0]

    return adj, (v0, best_cycles), loops


def _propagate_diagonal_board(adj, sc2, eff_r, v0, p0):
    """Deduce plugboard pairs via Bombe menu + Diagonal Board. Returns list or None on clash."""
    partner = [-1] * 26
    partner[v0] = p0
    partner[p0] = v0
    stack = [(v0, p0)]
    if p0 != v0:
        stack.append((p0, v0))

    while stack:
        u, a = stack.pop()
        for w, k in adj[u]:
            b = sc2[eff_r + (k % 26)][a]
            pw = partner[w]
            if pw != -1:
                if pw != b:
                    return None
                continue
            pb = partner[b]
            if pb != -1 and pb != w:
                return None
            partner[w] = b
            partner[b] = w
            stack.append((w, b))
            if b != w:
                stack.append((b, w))
    return partner


def _cycle_candidates(sc2, eff_r, cycle_ks, candidates=range(26)):
    """Return list of p0 in `candidates` that satisfy the cycle permutation."""
    c_maps = [sc2[eff_r + k] for k in cycle_ks]
    out = []
    for p in candidates:
        cur = p
        for cm in c_maps:
            cur = cm[cur]
        if cur == p:
            out.append(p)
    return out


def _build_r_tables(rotor):
    r_fwd, r_inv, _ = rotor
    return [
        (
            [(r_fwd[(x + r_pos) % 26] - r_pos) % 26 for x in range(26)],
            [(r_inv[(x + r_pos) % 26] - r_pos) % 26 for x in range(26)],
        )
        for r_pos in range(26)
    ]


def _run_bombe_single(ct, crib, offset, rotors, reflector, fourth_rotor=None, use_checking=True, menu_data=None, r_tables=None):
    """Run Bombe search across all 26^3 (or 26^4) positions for a fixed rotor/reflector set."""
    adj, anchor_info, loops = menu_data if menu_data is not None else _build_bombe_menu(ct, crib)
    if not anchor_info:
        return [], 0
    v0, best_cycles = anchor_info
    active = [u for u in range(26) if adj[u]]

    if r_tables is None:
        r_tables = _build_r_tables(rotors[2])
    m_tables = _build_r_tables(rotors[1])
    l_tables = _build_r_tables(rotors[0])
    f_tables = _build_r_tables(fourth_rotor) if fourth_rotor is not None else None
    f_positions = range(26) if f_tables is not None else (None,)

    stops = []
    base_shift = (offset + 1) % 26
    c1 = best_cycles[0] if best_cycles else None
    c2 = best_cycles[1] if len(best_cycles) > 1 else None
    r26 = range(26)

    for f_pos in f_positions:
        if f_pos is not None:
            f_in, f_out = f_tables[f_pos]
            ref_f = [f_out[reflector[f_in[x]]] for x in r26]
        else:
            ref_f = reflector

        for l_pos in r26:
            l_in, l_out = l_tables[l_pos]
            ref_l = [l_out[ref_f[l_in[x]]] for x in r26]

            for m_pos in r26:
                m_in, m_out = m_tables[m_pos]
                ref_lm = [m_out[ref_l[m_in[x]]] for x in r26]

                scramblers = [
                    [r_out[ref_lm[r_in[x]]] for x in r26]
                    for r_in, r_out in r_tables
                ]
                sc2 = scramblers + scramblers

                for r_start in r26:
                    eff_r = (r_start + base_shift) % 26
                    if c1 is not None:
                        cands = _cycle_candidates(sc2, eff_r, c1)
                        if not cands:
                            continue
                        if c2 is not None:
                            cands = _cycle_candidates(sc2, eff_r, c2, cands)
                            if not cands:
                                continue
                    else:
                        cands = r26

                    for p0 in cands:
                        partner = _propagate_diagonal_board(adj, sc2, eff_r, v0, p0)
                        if partner is None:
                            continue

                        if use_checking:
                            ok = True
                            for u in active:
                                if partner[u] == -1:
                                    found_comp = False
                                    for p_u in r26:
                                        if partner[p_u] != -1 and partner[p_u] != u:
                                            continue
                                        sub = _propagate_diagonal_board(adj, sc2, eff_r, u, p_u)
                                        if sub is not None and all(
                                            partner[i] == -1 or sub[i] == -1 or partner[i] == sub[i]
                                            for i in r26
                                        ):
                                            for i in r26:
                                                if partner[i] == -1 and sub[i] != -1:
                                                    partner[i] = sub[i]
                                            found_comp = True
                                            break
                                    if not found_comp:
                                        ok = False
                                        break
                            if not ok:
                                continue

                        # Format discovered stecker pairs
                        pairs = []
                        for i in range(26):
                            j = partner[i]
                            if j != -1 and i < j:
                                pairs.append(chr(i + 65) + chr(j + 65))
                        pos_str = (
                            f"{chr(f_pos + 65)} {chr(l_pos + 65)} {chr(m_pos + 65)} {chr(r_start + 65)}"
                            if f_pos is not None
                            else f"{chr(l_pos + 65)} {chr(m_pos + 65)} {chr(r_start + 65)}"
                        )
                        stops.append((pos_str, " ".join(pairs)))
                        break  # one stop per rotor setting

    return stops, loops


def _prepare_bombe_input(data, crib_raw, offset):
    ct_all = "".join(ch for ch in str(data).upper() if ch in _ALPHA)
    crib = "".join(ch for ch in str(crib_raw or "").upper() if ch in _ALPHA)
    off = int(offset or 0)
    if not ct_all or not crib:
        return None, None, "Please provide both ciphertext input and a crib."
    if off < 0 or off + len(crib) > len(ct_all):
        return None, None, f"Crib offset {off} with crib length {len(crib)} is out of bounds for ciphertext length {len(ct_all)}."
    ct_slice = ct_all[off:off + len(crib)]
    for i, (pc, cc) in enumerate(zip(crib, ct_slice)):
        if pc == cc:
            return None, None, f"Crib crash at position {i}: '{pc}' cannot encrypt to itself on Enigma."
    return ct_slice, crib, None


@register("Bombe")
def op_bombe(data, args):
    """Emulate the WW2 Bombe machine to recover Enigma rotor start positions and plugboard pairs."""
    a = normalize_args("Bombe", args)
    is_four = str(a[0]).strip().lower().startswith("4")
    fourth = _parse_rotor(a[1], "Bombe", 1) if is_four else None
    rotors = [
        _parse_rotor(a[2], "Bombe", 2),
        _parse_rotor(a[3], "Bombe", 3),
        _parse_rotor(a[4], "Bombe", 4),
    ]
    reflector = _parse_pairs_map(a[5], "Bombe", 5)
    off = int(a[7] or 0)
    use_checking = bool(a[8])

    ct_slice, crib, err = _prepare_bombe_input(data, a[6], off)
    if err:
        return err

    stops, loops = _run_bombe_single(ct_slice, crib, off, rotors, reflector, fourth, use_checking)
    lines = [f"Menu: crib={crib} (offset={off}, loops={loops}), stops={len(stops)}"]
    for pos_str, pairs_str in stops[:100]:
        lines.append(f"Start: {pos_str} | Plugboard: {pairs_str or '(none)'}")
    if len(stops) > 100:
        lines.append(f"... ({len(stops) - 100} more stops truncated)")
    return "\n".join(lines)


@register("Multiple Bombe")
def op_multiple_bombe(data, args):
    """Run the Bombe across multiple candidate rotor orders and reflectors."""
    a = normalize_args("Multiple Bombe", args)
    preset = a[0]
    preset_vals = ["", "", ""]
    if isinstance(preset, (list, tuple)) and len(preset) >= 3:
        preset_vals = [str(preset[0]), str(preset[1]), str(preset[2])]
    elif isinstance(preset, str):
        for item in META["Multiple Bombe"]["args"][0].get("value", []):
            if isinstance(item, dict) and item.get("name") == preset:
                v = item.get("value", ["", "", ""])
                preset_vals = [str(v[0]), str(v[1]), str(v[2])]
                break

    main_txt = str(a[1] or "").strip() or preset_vals[0]
    fourth_txt = str(a[2] or "").strip() or preset_vals[1]
    refl_txt = str(a[3] or "").strip() or preset_vals[2]
    off = int(a[5] or 0)
    use_checking = bool(a[6])

    ct_slice, crib, err = _prepare_bombe_input(data, a[4], off)
    if err:
        return err

    main_specs = [line.strip() for line in main_txt.splitlines() if line.strip()]
    fourth_specs = [line.strip() for line in fourth_txt.splitlines() if line.strip()]
    refl_specs = [line.strip() for line in refl_txt.splitlines() if line.strip()]

    if len(main_specs) < 3 or not refl_specs:
        return "Insufficient rotors or reflectors configured for Multiple Bombe."

    main_rotors = [(i + 1, _parse_rotor(s)) for i, s in enumerate(main_specs)]
    r_table_cache = {idx: _build_r_tables(rot) for idx, rot in main_rotors}
    menu_data = _build_bombe_menu(ct_slice, crib)
    fourth_rotors = [(i + 1, _parse_rotor(s)) for i, s in enumerate(fourth_specs)] if fourth_specs else [(None, None)]
    reflectors = [(i + 1, _parse_pairs_map(s)) for i, s in enumerate(refl_specs)]

    results = []
    loops_out = menu_data[2]
    for r_id, refl in reflectors:
        for f_id, f_rot in fourth_rotors:
            for idx_l, rot_l in main_rotors:
                for idx_m, rot_m in main_rotors:
                    if idx_m == idx_l:
                        continue
                    for idx_r, rot_r in main_rotors:
                        if idx_r == idx_l or idx_r == idx_m:
                            continue
                        stops, _ = _run_bombe_single(
                            ct_slice,
                            crib,
                            off,
                            [rot_l, rot_m, rot_r],
                            refl,
                            f_rot,
                            use_checking,
                            menu_data=menu_data,
                            r_tables=r_table_cache[idx_r],
                        )
                        if stops:
                            rot_desc = (
                                f"4th={f_id} {idx_l}-{idx_m}-{idx_r}"
                                if f_id is not None
                                else f"{idx_l}-{idx_m}-{idx_r}"
                            )
                            for pos_str, pairs_str in stops:
                                results.append(
                                    f"Rotors: {rot_desc} | Refl: {r_id} | Start: {pos_str} | Plugboard: {pairs_str or '(none)'}"
                                )

    lines = [f"Menu: crib={crib} (offset={off}, loops={loops_out}), stops={len(results)}"]
    lines.extend(results[:100])
    if len(results) > 100:
        lines.append(f"... ({len(results) - 100} more stops truncated)")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Colossus
# ---------------------------------------------------------------------------

_COLOSSUS_WHEEL_INDEX = {
    "S1": 0, "S2": 1, "S3": 2, "S4": 3, "S5": 4,
    "M37": 5, "M61": 6,
    "X1": 7, "X2": 8, "X3": 9, "X4": 10, "X5": 11,
}


def _stream_delta(codes):
    return [codes[i] ^ codes[i - 1] for i in range(1, len(codes))]


def _wheel_stream(bits, start_1, count, delta=False):
    n = len(bits)
    s0 = (start_1 - 1) % n
    if not delta:
        return [bits[(s0 + t) % n] for t in range(count)]
    return [bits[(s0 + t) % n] ^ bits[(s0 + t + 1) % n] for t in range(count)]


def _colossus_eval_program(program, z_codes, wheels, starts, set_total):
    """Run one of the built-in Colossus cryptanalysis programs."""
    n = len(z_codes)
    if n < 2 and program != "Letter Count":
        return "Tape too short for delta analysis."

    if program == "Letter Count":
        counts = {}
        for c in z_codes:
            counts[c] = counts.get(c, 0) + 1
        code_to_ch, _ = _build_ita2_tables("5/8/9")
        lines = [f"Total characters: {n}"]
        for code, cnt in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
            if cnt >= set_total:
                lines.append(f"{code_to_ch[code]}: {cnt}")
        return "\n".join(lines)

    dz = _stream_delta(z_codes)
    m = len(dz)

    if program.startswith("1+2=."):
        # Find X1 (41) and X2 (31) where (dZ1 ^ dZ2 ^ dX1 ^ dX2) == 0
        dz12 = [((c >> 4) ^ (c >> 3)) & 1 for c in dz]
        w1, w2 = wheels[7], wheels[8]
        l1, l2 = len(w1), len(w2)
        dx1_all = [[w1[(s + t) % l1] ^ w1[(s + t + 1) % l1] for t in range(m)] for s in range(l1)]
        dx2_all = [[w2[(s + t) % l2] ^ w2[(s + t + 1) % l2] for t in range(m)] for s in range(l2)]
        hits = []
        for s2 in range(l2):
            dx2 = dx2_all[s2]
            base = [a ^ b for a, b in zip(dz12, dx2)]
            for s1 in range(l1):
                dx1 = dx1_all[s1]
                score = sum(1 for a, b in zip(base, dx1) if a == b)
                if score >= set_total:
                    hits.append((score, s1 + 1, s2 + 1))
        hits.sort(reverse=True)
        thresh = set_total if set_total > 0 else (m // 2)
        shown = [h for h in hits if h[0] >= thresh][:25]
        if not shown:
            shown = hits[:10]
        lines = [f"Program: {program} (tape delta len={m}, total runs={l1 * l2})"]
        for score, x1, x2 in shown:
            lines.append(f"X1={x1} X2={x2} -> Count={score}")
        return "\n".join(lines)

    if program.startswith("4=5=/1=2"):
        # Given X1, X2, find X4 (26) and X5 (23) where d(Z^X)1^2 == d(Z^X)4^5
        dx1 = _wheel_stream(wheels[7], starts[7], m, delta=True)
        dx2 = _wheel_stream(wheels[8], starts[8], m, delta=True)
        left = [(((dz[t] >> 4) ^ (dz[t] >> 3)) & 1) ^ dx1[t] ^ dx2[t] for t in range(m)]
        dz45 = [((c >> 1) ^ c) & 1 for c in dz]
        w4, w5 = wheels[10], wheels[11]
        l4, l5 = len(w4), len(w5)
        dx4_all = [[w4[(s + t) % l4] ^ w4[(s + t + 1) % l4] for t in range(m)] for s in range(l4)]
        dx5_all = [[w5[(s + t) % l5] ^ w5[(s + t + 1) % l5] for t in range(m)] for s in range(l5)]
        hits = []
        for s5 in range(l5):
            dx5 = dx5_all[s5]
            base = [left[t] ^ dz45[t] ^ dx5[t] for t in range(m)]
            for s4 in range(l4):
                dx4 = dx4_all[s4]
                score = sum(1 for a, b in zip(base, dx4) if a == b)
                if score >= set_total:
                    hits.append((score, s4 + 1, s5 + 1))
        hits.sort(reverse=True)
        shown = hits[:25]
        lines = [f"Program: {program} (X1={starts[7]}, X2={starts[8]}, delta len={m})"]
        for score, x4, x5 in shown:
            lines.append(f"X4={x4} X5={x5} -> Count={score}")
        return "\n".join(lines)

    if program.startswith("/,5,U"):
        # Count occurrences of /, 5, U (0b00000, 0b11111, 0b11100) in d(Z^X) to find X3 (29)
        dx1 = _wheel_stream(wheels[7], starts[7], m, delta=True)
        dx2 = _wheel_stream(wheels[8], starts[8], m, delta=True)
        dx4 = _wheel_stream(wheels[10], starts[10], m, delta=True)
        dx5 = _wheel_stream(wheels[11], starts[11], m, delta=True)
        targets = (0, 31, 28)  # '/', '5', 'U'
        w3 = wheels[9]
        l3 = len(w3)
        hits = []
        for s3 in range(l3):
            dx3 = _wheel_stream(w3, s3 + 1, m, delta=True)
            score = 0
            for t in range(m):
                v = dz[t] ^ (
                    (dx1[t] << 4) | (dx2[t] << 3) | (dx3[t] << 2) | (dx4[t] << 1) | dx5[t]
                )
                if v in targets:
                    score += 1
            if score >= set_total:
                hits.append((score, s3 + 1))
        hits.sort(reverse=True)
        lines = [f"Program: {program} (X1={starts[7]}, X2={starts[8]}, X4={starts[10]}, X5={starts[11]})"]
        for score, x3 in hits[:29]:
            lines.append(f"X3={x3} -> Count={score}")
        return "\n".join(lines)

    return f"Unknown Colossus program: {program}"


@register("Colossus")
def op_colossus(data, args):
    """Emulate the WW2 Colossus Mark II cryptanalytic computer for Lorenz SZ40/42."""
    a = normalize_args("Colossus", args)
    pattern = str(a[1] or "KH Pattern").strip()
    qbus_z = str(a[2] or "").strip()
    qbus_x = str(a[3] or "").strip()
    qbus_p = str(a[4] or "").strip()
    k_opt = str(a[6] or "Select Program").strip()
    program = str(a[7] or "").strip()
    set_total = int(a[42] or 0)
    fast_step = str(a[43] or "").strip()
    slow_step = str(a[44] or "").strip()

    # Start positions in master control panel order: X1..X5 [45..49], M61 [50], M37 [51], S1..S5 [52..56]
    starts = [
        int(a[52] or 1), int(a[53] or 1), int(a[54] or 1), int(a[55] or 1), int(a[56] or 1),
        int(a[51] or 1), int(a[50] or 1),
        int(a[45] or 1), int(a[46] or 1), int(a[47] or 1), int(a[48] or 1), int(a[49] or 1),
    ]
    lugs = _lorenz_pattern_lugs(pattern)
    wheels = [_lugs_to_bits(s) for s in lugs]

    z_codes = _encode_ita2_chars(data, "5/8/9")
    if not z_codes:
        return "No valid ITA2 characters in input."

    if k_opt == "Select Program":
        if not program:
            return f"Colossus ready ({pattern}, {len(z_codes)} ITA2 chars). Select a program or configure K Rack switches."
        return _colossus_eval_program(program, z_codes, wheels, starts, set_total)

    # Custom K Rack mode (Conditional / Addition / Advanced)
    use_cond = k_opt in ("Top Section - Conditional", "Advanced")
    use_add = k_opt in ("Bottom Section - Addition", "Advanced")

    cond_rows = []
    if use_cond:
        for r_idx in range(3):
            base = 9 + r_idx * 7
            switches = [str(a[base + q] or "").strip() for q in range(5)]
            neg = bool(a[base + 5])
            ctr = str(a[base + 6] or "").strip()
            if ctr and ctr in "12345":
                cond_rows.append((switches, neg, int(ctr) - 1))
        neg_all = bool(a[30])
    else:
        neg_all = False

    add_mask = 0
    if use_add:
        for q in range(5):
            if bool(a[32 + q]):
                add_mask |= 1 << (4 - q)
        add_eq_str = str(a[37] or "").strip()
        add_eq = 1 if add_eq_str == "x" else 0
        add_ctr1 = bool(a[38])
        add_neg_all = bool(a[39])
    else:
        add_ctr1 = False
        add_neg_all = False

    is_delta = ("Δ" in qbus_z) or ("Δ" in qbus_x) or ("Δ" in qbus_p)
    z_stream = _stream_delta(z_codes) if "Δ" in qbus_z else (z_codes[1:] if is_delta else z_codes)
    if not qbus_z:
        z_stream = [0] * len(z_stream)
    m = len(z_stream)

    fast_idx = _COLOSSUS_WHEEL_INDEX.get(fast_step)
    slow_idx = _COLOSSUS_WHEEL_INDEX.get(slow_step)
    fast_range = range(1, len(wheels[fast_idx]) + 1) if fast_idx is not None else [None]
    slow_range = range(1, len(wheels[slow_idx]) + 1) if slow_idx is not None else [None]

    def _pack_5wheel_stream(base_idx, qbus):
        if not qbus:
            return [0] * m
        cols = [_wheel_stream(wheels[base_idx + i], starts[base_idx + i], m, "Δ" in qbus) for i in range(5)]
        return [
            (cols[0][t] << 4) | (cols[1][t] << 3) | (cols[2][t] << 2) | (cols[3][t] << 1) | cols[4][t]
            for t in range(m)
        ]

    step_idxs = {idx for idx in (fast_idx, slow_idx) if idx is not None}
    x_dynamic = any(7 <= idx <= 11 for idx in step_idxs)
    p_dynamic = any(0 <= idx <= 4 for idx in step_idxs)
    x_stream = None if x_dynamic else _pack_5wheel_stream(7, qbus_x)
    p_stream = None if p_dynamic else _pack_5wheel_stream(0, qbus_p)

    hits = []
    for sv in slow_range:
        if slow_idx is not None:
            starts[slow_idx] = sv
        for fv in fast_range:
            if fast_idx is not None:
                starts[fast_idx] = fv

            if x_dynamic:
                x_stream = _pack_5wheel_stream(7, qbus_x)
            if p_dynamic:
                p_stream = _pack_5wheel_stream(0, qbus_p)

            counters = [0, 0, 0, 0, 0]
            for t in range(m):
                q = z_stream[t] ^ x_stream[t] ^ p_stream[t]
                if use_cond and cond_rows:
                    for switches, neg, ctr_idx in cond_rows:
                        matched = True
                        for bit_i, sw in enumerate(switches):
                            if sw == "x" and not ((q >> (4 - bit_i)) & 1):
                                matched = False
                                break
                            if sw == "." and ((q >> (4 - bit_i)) & 1):
                                matched = False
                                break
                        if neg:
                            matched = not matched
                        if neg_all:
                            matched = not matched
                        if matched:
                            counters[ctr_idx] += 1
                if use_add and add_ctr1:
                    masked = q & add_mask
                    parity = bin(masked).count("1") & 1
                    ok = (parity == add_eq)
                    if add_neg_all:
                        ok = not ok
                    if ok:
                        counters[0] += 1

            max_c = max(counters)
            if max_c >= set_total:
                label_parts = []
                if slow_idx is not None:
                    label_parts.append(f"{slow_step}={sv}")
                if fast_idx is not None:
                    label_parts.append(f"{fast_step}={fv}")
                label = " ".join(label_parts) or "Run"
                hits.append((max_c, label, tuple(counters)))

    hits.sort(key=lambda item: -item[0])
    lines = [f"Colossus K Rack ({pattern}, len={m}, runs={len(fast_range) * len(slow_range)})"]
    for max_c, label, ctrs in hits[:25]:
        lines.append(f"{label} -> C1={ctrs[0]} C2={ctrs[1]} C3={ctrs[2]} C4={ctrs[3]} C5={ctrs[4]}")
    return "\n".join(lines)
