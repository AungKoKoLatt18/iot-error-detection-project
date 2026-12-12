"""
dc_common.py - shared helpers for the IoT Sensor Network project
================================================================
Scenario
    Error injection : Bit Flip, Character Substitution, Character Insertion
    Error detection : Parity Bit, 2D Parity, Hamming Code

Packet format (one line per packet, terminated with '\\n' = framing):
    SENSOR_ID|DATA|PARITY:<p>;2DPARITY:<rows>_<cols>;HAMMING:<hex check nibbles>

All text is ASCII (sent as latin-1 bytes) so that Wireshark shows it readable.
Only plain ASCII is used on purpose: the console of any OS can print it.
"""
import random
import string
from datetime import datetime

# --------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------
M_PARITY = "PARITY"
M_2D = "2DPARITY"
M_HAMMING = "HAMMING"
METHOD_ORDER = [M_PARITY, M_2D, M_HAMMING]

INJ_NONE = "none"
INJ_BITFLIP = "bitflip"
INJ_SUBST = "substitute"
INJ_INSERT = "insert"
INJECTION_NAMES = {
    INJ_NONE: "No Error (error-free)",
    INJ_BITFLIP: "Bit Flip",
    INJ_SUBST: "Character Substitution",
    INJ_INSERT: "Character Insertion",
}

SAMPLE_DATA = "TEMP=28.5;HUM=65;AIR=42"
CHAR_POOL = string.ascii_letters + string.digits      # used for substitution / insertion

# Hamming(12,8): positions 1..12, check bits at 1,2,4,8, data bits at the rest
HAM_DATA_POS = [3, 5, 6, 7, 9, 10, 11, 12]


def now():
    return datetime.now().strftime("%H:%M:%S")


# --------------------------------------------------------------------------
# Framing (newline-delimited messages over a TCP byte stream)
# --------------------------------------------------------------------------
def send_line(sock, text):
    sock.sendall(text.encode("latin-1") + b"\n")


def read_lines(sock):
    """Yield complete newline-terminated messages from a TCP stream.
    TCP is a byte stream: one recv() may hold half a message or several."""
    buf = b""
    while True:
        chunk = sock.recv(4096)
        if not chunk:                 # peer closed the connection
            return
        buf += chunk
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            yield line.decode("latin-1").rstrip("\r")


# --------------------------------------------------------------------------
# Packet build / parse
# --------------------------------------------------------------------------
def build_packet(sensor_id, data, controls):
    ctrl = ";".join(f"{m}:{controls[m]}" for m in METHOD_ORDER)
    return f"{sensor_id}|{data}|{ctrl}"


def parse_packet(line):
    """Return (sensor_id, data, controls_dict, raw_control_string).
    The control field is taken from the RIGHT so that a corrupted DATA field
    that happens to contain '|' can never break parsing."""
    try:
        sensor_id, rest = line.split("|", 1)
        data, raw_ctrl = rest.rsplit("|", 1)
        controls = {}
        for item in raw_ctrl.split(";"):
            name, value = item.split(":", 1)
            controls[name] = value
    except ValueError:
        raise ValueError(f"Malformed packet: {line!r}")
    return sensor_id, data, controls, raw_ctrl


def validate_data(data):
    if not data:
        return "data is empty"
    if any(ord(c) > 126 or ord(c) < 32 for c in data):
        return "only printable ASCII characters are allowed"
    if "|" in data:
        return "the character '|' is reserved as field separator"
    return None


def generate_sensor_data(rng=random):
    return (f"TEMP={rng.uniform(15, 40):.1f};HUM={rng.randint(20, 95)};"
            f"AIR={rng.randint(10, 150)}")


# --------------------------------------------------------------------------
# Bit helpers
# --------------------------------------------------------------------------
def to_bits(ch):
    return format(ord(ch), "08b")


def data_bits(data):
    return "".join(to_bits(c) for c in data)


def show_char(ch):
    return f"'{ch}'" if 32 <= ord(ch) < 127 else f"0x{ord(ch):02X}"


# ==========================================================================
# 1) PARITY BIT  (even parity over the whole message)
# ==========================================================================
def parity_compute(data):
    return str(data_bits(data).count("1") % 2)


def parity_check(data, control):
    ones = data_bits(data).count("1")
    calc = str(ones % 2)
    ok = calc == control.strip()
    detail = [f"number of 1-bits in data = {ones} -> even parity bit = {calc}",
              f"received parity bit = {control.strip()}  ->  "
              f"{'match' if ok else 'MISMATCH'}"]
    return {"ok": ok, "detail": detail}


# ==========================================================================
# 2) 2D PARITY  (one row per character, 8 columns = bit positions b7..b0)
# ==========================================================================
def twod_compute(data):
    bits = [to_bits(c) for c in data]
    rows = "".join(str(b.count("1") % 2) for b in bits)
    cols = "".join(str(sum(int(b[j]) for b in bits) % 2) for j in range(8))
    return f"{rows}_{cols}"


def matrix_lines(data, rows, cols, bad_rows=(), bad_cols=()):
    """Pretty-print the parity matrix (ASCII only)."""
    out = ["   char | b7 b6 b5 b4 b3 b2 b1 b0 | row-par"]
    for i, ch in enumerate(data):
        bits = " ".join(to_bits(ch))
        flag = "  <-- row error" if i in bad_rows else ""
        out.append(f"   {show_char(ch):>4} |  " + bits.replace(" ", "  ")
                   + f" |    {rows[i]}{flag}")
    out.append("   -----+---------------------------+---------")
    out.append("   col  |  " + "  ".join(cols) + " |")
    if bad_cols:
        out.append("   err  |  " + "  ".join("^" if j in bad_cols else " "
                                              for j in range(8)) + " |")
    return out


def twod_check(data, control):
    try:
        rx_rows, rx_cols = control.strip().split("_")
    except ValueError:
        return {"ok": False, "detail": ["malformed control field"],
                "length_mismatch": True, "bad_rows": [], "bad_cols": [],
                "located": None, "corrected": None}
    if len(rx_rows) != len(data):
        return {"ok": False, "length_mismatch": True, "bad_rows": [],
                "bad_cols": [], "located": None, "corrected": None,
                "detail": [f"FRAME MISMATCH: matrix has {len(data)} rows but the "
                           f"sender's row-parity field has {len(rx_rows)} bits",
                           "-> data length changed during transmission"]}
    calc_rows, calc_cols = twod_compute(data).split("_")
    bad_rows = [i for i in range(len(data)) if calc_rows[i] != rx_rows[i]]
    bad_cols = [j for j in range(8) if calc_cols[j] != rx_cols[j]]
    ok = not bad_rows and not bad_cols
    detail = [f"recalculated row parities : {calc_rows}",
              f"received     row parities : {rx_rows}",
              f"recalculated col parities : {calc_cols}",
              f"received     col parities : {rx_cols}"]
    located = corrected = None
    if ok:
        detail.append("all row and column parities match")
    else:
        detail.append(f"mismatching rows (char index) = {bad_rows}, "
                      f"mismatching columns (bit) = {[7 - j for j in bad_cols]}")
        if len(bad_rows) == 1 and len(bad_cols) == 1:
            r, c = bad_rows[0], bad_cols[0]
            located = (r, 7 - c)
            fixed = list(to_bits(data[r]))
            fixed[c] = "1" if fixed[c] == "0" else "0"
            corrected = data[:r] + chr(int("".join(fixed), 2)) + data[r + 1:]
            detail.append(f"single-bit error located: char #{r}, bit b{7 - c} "
                          f"(2D parity could even correct it)")
    return {"ok": ok, "detail": detail, "length_mismatch": False,
            "bad_rows": bad_rows, "bad_cols": bad_cols,
            "calc_rows": calc_rows, "calc_cols": calc_cols,
            "located": located, "corrected": corrected}


# ==========================================================================
# 3) HAMMING CODE  - Hamming(12,8) applied to every character (byte)
#    The sender transmits only the 4 check bits of each byte (1 hex digit).
#    check bit k = XOR of the data bits whose codeword position has bit k set.
# ==========================================================================
def _ham_nibble(ch):
    n = 0
    for bit, pos in zip(to_bits(ch), HAM_DATA_POS):
        if bit == "1":
            n ^= pos
    return n


def hamming_compute(data):
    return "".join(format(_ham_nibble(c), "X") for c in data)


def hamming_codeword(ch):
    """12-bit codeword string (positions 1..12) for one character."""
    cw = {}
    for bit, pos in zip(to_bits(ch), HAM_DATA_POS):
        cw[pos] = bit
    n = _ham_nibble(ch)
    for k in range(4):
        cw[1 << k] = str((n >> k) & 1)
    return "".join(cw[p] for p in range(1, 13))


def hamming_check(data, control):
    ctrl = control.strip()
    if len(ctrl) != len(data):
        return {"ok": False, "length_mismatch": True, "syndromes": [],
                "correction": "NOT_POSSIBLE", "corrected_data": None,
                "detail": [f"FRAME MISMATCH: {len(data)} characters received but "
                           f"{len(ctrl)} Hamming check groups were sent",
                           "-> error detected; correction is NOT possible "
                           "(characters were inserted/deleted)"]}
    syndromes = []
    for ch, c in zip(data, ctrl):
        syndromes.append(_ham_nibble(ch) ^ int(c, 16))
    detail = [f"recalculated check nibbles : {hamming_compute(data)}",
              f"received     check nibbles : {ctrl}"]
    bad = [(i, s) for i, s in enumerate(syndromes) if s]
    if not bad:
        detail.append("syndrome = 0 for every character -> no error")
        return {"ok": True, "length_mismatch": False, "syndromes": syndromes,
                "correction": "NONE_NEEDED", "corrected_data": data,
                "detail": detail}
    fixed = list(data)
    correctable = True
    for i, s in bad:
        if s in HAM_DATA_POS:
            idx = HAM_DATA_POS.index(s)          # 0 = MSB
            bits = list(to_bits(data[i]))
            bits[idx] = "1" if bits[idx] == "0" else "0"
            fixed[i] = chr(int("".join(bits), 2))
            detail.append(f"char #{i} {show_char(data[i])}: syndrome = {s} "
                          f"(codeword position {s} = data bit b{7 - idx}) "
                          f"-> flip it -> {show_char(fixed[i])}")
        else:
            correctable = False
            detail.append(f"char #{i} {show_char(data[i])}: syndrome = {s} "
                          f"does not point to a valid data bit -> not correctable")
    return {"ok": False, "length_mismatch": False, "syndromes": syndromes,
            "correction": "CORRECTED" if correctable else "NOT_POSSIBLE",
            "corrected_data": "".join(fixed) if correctable else None,
            "detail": detail}


# --------------------------------------------------------------------------
# All three methods at once
# --------------------------------------------------------------------------
def compute_all(data):
    return {M_PARITY: parity_compute(data),
            M_2D: twod_compute(data),
            M_HAMMING: hamming_compute(data)}


def check_all(data, controls):
    return {M_PARITY: parity_check(data, controls[M_PARITY]),
            M_2D: twod_check(data, controls[M_2D]),
            M_HAMMING: hamming_check(data, controls[M_HAMMING])}


# ==========================================================================
# ERROR INJECTION (used by the server only)
#   Results always stay printable ASCII and never contain '|' or '\n' so that
#   the framing of the TCP stream and the packet parser are never broken.
# ==========================================================================
def _acceptable(ch):
    return 32 <= ord(ch) < 127 and ch != "|"


def inject_bitflip(data, rng):
    for _ in range(1000):
        i = rng.randrange(len(data))
        b = rng.randrange(7)                    # bits b0..b6 keep it ASCII
        new = chr(ord(data[i]) ^ (1 << b))
        if _acceptable(new):
            out = data[:i] + new + data[i + 1:]
            info = (f"flipped bit b{b} of char #{i}: {show_char(data[i])} "
                    f"({to_bits(data[i])}) -> {show_char(new)} ({to_bits(new)})")
            return out, info, [i]
    raise RuntimeError("could not find a valid bit to flip")


def inject_substitute(data, rng):
    i = rng.randrange(len(data))
    new = rng.choice([c for c in CHAR_POOL if c != data[i]])
    out = data[:i] + new + data[i + 1:]
    info = (f"replaced char #{i}: {show_char(data[i])} ({to_bits(data[i])}) -> "
            f"{show_char(new)} ({to_bits(new)})")
    return out, info, [i]


def inject_insert(data, rng):
    i = rng.randrange(len(data) + 1)
    new = rng.choice(CHAR_POOL)
    out = data[:i] + new + data[i:]
    info = (f"inserted {show_char(new)} ({to_bits(new)}) at position #{i}; "
            f"length {len(data)} -> {len(out)}")
    return out, info, [i]


def inject(method, data, rng):
    """Return (corrupted_data, description, changed_positions)."""
    if method == INJ_NONE:
        return data, "no corruption applied (error-free transmission)", []
    if method == INJ_BITFLIP:
        return inject_bitflip(data, rng)
    if method == INJ_SUBST:
        return inject_substitute(data, rng)
    if method == INJ_INSERT:
        return inject_insert(data, rng)
    raise ValueError(method)
