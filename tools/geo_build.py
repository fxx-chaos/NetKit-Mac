"""Build the local NetKit country lookup table from Apps Connect's MMDB.

Example: python3 -IB tools/geo_build.py --source /path/Country.mmdb build/Countries.bin
The input is the user's local GeoLite2-derived database. No network requests,
IP samples, or application preferences are involved.

The headerless output contains one 6-byte node per source tree node. Each
child is a 24-bit big-endian node index, or LEAF | tag. Two-letter country
tags are big-endian ASCII. Other tags are listed below and are not countries.
Lookups start at node 0 and prepend 96 zero bits to IPv4 addresses.
"""
import argparse
import os
from pathlib import Path
import tempfile


MARKER = b"\xab\xcd\xefMaxMind.com"
LEAF = 0x800000
SPECIAL = {
    "PRIVATE": 1, "CLOUDFLARE": 2, "GOOGLE": 3, "CLOUDFRONT": 4,
    "FACEBOOK": 5, "FASTLY": 6, "NETFLIX": 7, "TELEGRAM": 8,
    "TOR": 9, "TWITTER": 10,
}


class Decoder:
    """Decode MMDB v2 records within a single bounded section."""

    def __init__(self, data, start, end):
        self.data, self.start, self.end = data, start, end

    def take(self, p, size):
        if p < self.start or p + size > self.end:
            raise ValueError("MMDB field outside its section")
        return self.data[p:p + size]

    def number(self, p, n):
        return int.from_bytes(self.take(p, n), "big")

    def record(self, p):
        self.remaining = 4096
        obj, _ = self.read(p)
        if not isinstance(obj, dict):
            raise ValueError("expected an MMDB map")
        return obj

    def read(self, p, depth=0):
        self.remaining -= 1
        if depth > 24 or self.remaining < 0:
            raise ValueError("invalid MMDB nesting or pointer cycle")
        ctrl = self.number(p, 1)
        p += 1
        kind, size = ctrl >> 5, ctrl & 31
        if kind == 1:
            width = 1 + ((ctrl >> 3) & 3)
            offset = (0, 0, 2048, 526336, 0)[width]
            if width != 4:
                offset += (ctrl & 7) << (8 * width)
            offset += self.number(p, width)
            return self.read(self.start + offset, depth + 1)[0], p + width
        if kind == 0:
            kind = 7 + self.number(p, 1)
            p += 1
        if size >= 29:
            width = size - 28
            size = (0, 29, 285, 65821)[width] + self.number(p, width)
            p += width
        if kind == 2:
            return self.take(p, size).decode("utf-8"), p + size
        if kind in (5, 6, 8, 9, 10) and size <= 16:
            return self.number(p, size), p + size
        if kind == 14 and size < 2:
            return bool(size), p
        if kind == 7:
            obj = {}
            for _ in range(size):
                key, p = self.read(p, depth + 1)
                if not isinstance(key, str) or key in obj:
                    raise ValueError("invalid MMDB map key")
                obj[key], p = self.read(p, depth + 1)
            return obj, p
        if kind == 11:
            arr = []
            for _ in range(size):
                item, p = self.read(p, depth + 1)
                arr.append(item)
            return arr, p
        # Other scalar fields (binary and floating-point) are not used.
        if kind in (3, 4, 15):
            self.take(p, size)
            return None, p + size
        raise ValueError("unsupported MMDB type or field length")


def tag(record):
    country = record.get("country")
    code = country.get("iso_code") if isinstance(country, dict) else None
    if not isinstance(code, str):
        return 0
    if len(code) == 2 and all("A" <= c <= "Z" for c in code):
        return int.from_bytes(code.encode("ascii"), "big")
    return SPECIAL.get(code, 0)


def build(data):
    marker = data.rfind(MARKER, max(0, len(data) - 131072))
    if marker < 0:
        raise ValueError("missing MMDB metadata")
    start = marker + len(MARKER)
    meta = Decoder(data, start, len(data)).record(start)
    if (meta.get("binary_format_major_version"), meta.get("ip_version"),
            meta.get("record_size")) != (2, 6, 24):
        raise ValueError("expected an IPv6 MMDB v2 tree with 24-bit nodes")
    count = meta.get("node_count")
    if not isinstance(count, int) or not 0 < count < LEAF:
        raise ValueError("invalid MMDB node count")
    end = count * 6
    if end + 16 >= marker or data[end:end + 16] != bytes(16):
        raise ValueError("invalid MMDB data separator")
    decoder = Decoder(data, end + 16, marker)
    table = bytearray(data[:end])
    leaves = {count: LEAF.to_bytes(3, "big")}
    for p in range(0, end, 3):
        child = int.from_bytes(data[p:p + 3], "big")
        if child < count:
            continue
        if child not in leaves:
            record = decoder.record(end + child - count)
            leaves[child] = (LEAF | tag(record)).to_bytes(3, "big")
        table[p:p + 3] = leaves[child]
    if not any(v[1] for v in leaves.values()):
        raise ValueError("database did not contain country codes")
    return table


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--source", type=Path, required=True)
    args = parser.parse_args()
    if args.output.resolve() == args.source.resolve():
        parser.error("output must not replace source")
    try:
        table = build(args.source.read_bytes())
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=args.output.parent, delete=False) as tmp:
            temp = Path(tmp.name)
        try:
            temp.write_bytes(table)
            temp.chmod(0o600)
            os.replace(temp, args.output)
        finally:
            temp.unlink(missing_ok=True)
    except (OSError, ValueError) as e:
        parser.error(str(e))
    print(f"NetKit country table: {len(table)//6:,} nodes, {len(table):,} bytes")


if __name__ == "__main__":
    main()
