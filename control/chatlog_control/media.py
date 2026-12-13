"""Bounded PNG/JPEG container checks. No pixel decoder or metadata scrubber.

This rejects structural damage and extra trailing bytes, not every possible
entropy coding error. Embedded metadata and visible content may be sensitive.
"""
from __future__ import annotations

import re
import zlib

from .contract import MAX_ATTACHMENT, Refused


_PNG = b"\x89PNG\r\n\x1a\n"
_PNG_DEPTHS = {0: (1, 2, 4, 8, 16), 2: (8, 16), 3: (1, 2, 4, 8), 4: (8, 16), 6: (8, 16)}
_ADAM7 = ((0, 0, 8, 8), (4, 0, 8, 8), (0, 4, 4, 8), (2, 0, 4, 4),
          (0, 2, 2, 4), (1, 0, 2, 2), (0, 1, 1, 2))
_JPEG_MARKER = re.compile(rb"\xff[^\x00]")
_MAX_PARTS = 8192
_MAX_METADATA = 1024 * 1024


def _check(ok):
    if not ok:
        raise Refused("unsupported_image")


def _number(data):
    return int.from_bytes(data, "big")


def _dimensions(width, height):
    _check(0 < width <= 16384 and 0 < height <= 16384 and width * height <= 24_000_000)


def _png_rows(header):
    width, height = _number(header[:4]), _number(header[4:8])
    _dimensions(width, height)
    depth, color, compression, filtering, interlace = header[8:]
    _check(depth in _PNG_DEPTHS.get(color, ()) and compression == filtering == 0 and interlace <= 1)
    bits = depth * {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[color]
    rows = []
    for x, y, dx, dy in (_ADAM7 if interlace else ((0, 0, 1, 1),)):
        columns = len(range(x, width, dx))
        if columns:
            rows.extend([1 + (bits * columns + 7) // 8] * len(range(y, height, dy)))
    _check(sum(rows) <= 128 * 1024 * 1024)
    return rows


def _png_data(blocks, rows):
    # Bound both compressed input slices and expanded output. Validate row
    # boundaries without reconstructing pixels or allocating a whole bitmap.
    stream = zlib.decompressobj()
    offset = next_row = row = 0
    for block in blocks:
        for pos in range(0, len(block), 65536):
            part = block[pos:pos + 65536]
            while part:
                raw = stream.decompress(part, 65536)
                _check(not stream.unused_data)
                part = stream.unconsumed_tail
                while next_row < offset + len(raw):
                    _check(row < len(rows) and raw[next_row - offset] <= 4)
                    next_row += rows[row]
                    row += 1
                offset += len(raw)
    _check(stream.eof and row == len(rows) and offset == next_row)


def _ancillary_size(kind, payload, budget):
    # Color profiles and textual metadata can carry a separate zlib stream.
    _check(len(payload) <= budget)
    if kind not in (b"iCCP", b"zTXt", b"iTXt"):
        return len(payload)
    name, tail = payload.split(b"\0", 1)
    _check(1 <= len(name) <= 79)
    if kind == b"iTXt":
        _check(tail[:2] in (b"\0\0", b"\1\0"))
        if not tail[0]:
            return len(payload)
        compressed = tail[2:].split(b"\0", 2)[2]
    else:
        _check(tail[0] == 0)
        compressed = tail[1:]
    stream = zlib.decompressobj()
    raw = stream.decompress(compressed, budget + 1)
    _check(stream.eof and not stream.unused_data and len(raw) <= budget)
    return max(len(raw), len(payload))


def _png(data):
    pos, metadata = len(_PNG), 0
    blocks = []
    palette = closed = False
    for index in range(_MAX_PARTS):
        _check(pos + 12 <= len(data))
        length, kind = _number(data[pos:pos + 4]), data[pos + 4:pos + 8]
        end = pos + 8 + length
        _check(end + 4 <= len(data) and kind.isalpha() and kind[2:3].isupper())
        _check(zlib.crc32(memoryview(data)[pos + 4:end]) == _number(data[end:end + 4]))
        payload, pos = data[pos + 8:end], end + 4
        if index == 0:
            _check(kind == b"IHDR" and length == 13)
            rows = _png_rows(payload)
            depth, color = payload[8:10]
        elif kind == b"PLTE":
            _check(not palette and not blocks and color not in (0, 4))
            _check(0 < length <= 768 and length % 3 == 0)
            _check(color != 3 or length // 3 <= 2 ** depth)
            palette = True
        elif kind == b"IDAT":
            _check(not closed and (color != 3 or palette))
            blocks.append(payload)
        elif kind == b"IEND":
            _check(not length and pos == len(data) and blocks)
            _png_data(blocks, rows)
            return
        else:
            _check(kind[:1].islower() and kind not in (b"acTL", b"fcTL", b"fdAT"))
            metadata += _ancillary_size(kind, payload, _MAX_METADATA - metadata)
            closed = bool(blocks)
    _check(False)


def _jpeg_tables(marker, payload, tables):
    pos = 0
    _check(payload)
    while pos < len(payload):
        key = payload[pos]
        pos += 1
        _check(key & 15 <= 3 and key >> 4 <= 1)
        if marker == 0xDB:  # Quantization table
            size = 64 * (1 + (key >> 4))
            _check(pos + size <= len(payload))
            step = size // 64
            _check(all(_number(payload[i:i + step]) for i in range(pos, pos + size, step)))
            key &= 15
        else:  # Huffman table counts followed by symbols
            _check(pos + 16 <= len(payload))
            counts = payload[pos:pos + 16]
            size = sum(counts)
            pos += 16
            _check(0 < size <= 256 and pos + size <= len(payload))
            slots = 1
            for count in counts:
                slots = 2 * slots - count
                _check(slots > 0)
        tables.add((marker, key))
        pos += size


def _jpeg_scan_end(data, pos, interval, max_blocks):
    # FF 00 is a stuffed data byte, FF D0 .. D7 may interrupt a scan.
    restart = 0
    while True:
        match = _JPEG_MARKER.search(data, pos)
        _check(match and match.start() > pos)
        marker = match.start()
        end = marker + 1
        while data[end] == 0xFF:
            end += 1
        if not 0xD0 <= data[end] <= 0xD7:
            return marker
        _check(interval and data[end] == 0xD0 + restart % 8)
        restart += 1
        _check(restart * interval < max_blocks)
        pos = end + 1


def _jpeg(data):
    pos, interval, scans, metadata, table_bytes = 2, 0, 0, 0, 0
    components, tables, covered = {}, set(), set()
    previous = None
    for _ in range(_MAX_PARTS):
        _check(data[pos] == 0xFF)
        while data[pos] == 0xFF:
            pos += 1
        marker = data[pos]
        pos += 1
        if marker == 0xD9:
            _check(previous == 0xDA and pos == len(data) and covered == set(components))
            return
        size = _number(data[pos:pos + 2])
        _check(2 <= size <= len(data) - pos)
        payload = data[pos + 2:pos + size]
        pos += size
        if marker in (0xC0, 0xC1, 0xC2):
            _check(not components and payload[0] == 8)
            width, height = _number(payload[3:5]), _number(payload[1:3])
            _dimensions(width, height)
            max_blocks = ((width + 7) // 8) * ((height + 7) // 8)
            _check(1 <= payload[5] <= 4 and len(payload) == 6 + 3 * payload[5])
            progressive = marker == 0xC2
            for i in range(6, len(payload), 3):
                component, sampling, table = payload[i:i + 3]
                _check(component not in components and table <= 3)
                _check(1 <= sampling >> 4 <= 4 and 1 <= sampling & 15 <= 4)
                components[component] = table
        elif marker in (0xDB, 0xC4):
            table_bytes += len(payload)
            _check(table_bytes <= _MAX_METADATA)
            _jpeg_tables(marker, payload, tables)
        elif marker == 0xDD:
            _check(len(payload) == 2)
            interval = _number(payload)
        elif marker == 0xDA:
            scans += 1
            _check(scans <= 128 and 1 <= payload[0] <= len(components))
            _check(len(payload) == 4 + 2 * payload[0])
            start, stop, bits = payload[-3:]
            if progressive:
                _check((start == stop == 0) or (0 < start <= stop < 64 and payload[0] == 1))
                _check(bits & 15 <= 13 and bits >> 4 in (0, (bits & 15) + 1))
            else:
                _check((start, stop, bits) == (0, 63, 0))
            ids = payload[1:-3:2]
            _check(len(set(ids)) == len(ids))
            for component, selector in zip(ids, payload[2:-3:2]):
                _check(component in components and (0xDB, components[component]) in tables)
                _check(selector >> 4 <= 3 and selector & 15 <= 3)
                if start == 0 and bits >> 4 == 0:
                    _check(component not in covered and (0xC4, selector >> 4) in tables)
                    covered.add(component)
                else:
                    _check(component in covered)
                if stop > 0:
                    _check((0xC4, 0x10 | (selector & 15)) in tables)
            end = _jpeg_scan_end(data, pos, interval, max_blocks)
            if start == 0 and bits >> 4 == 0:
                # Even at 4x4 subsampling, each initial DC scan needs at least
                # one code bit per 32x32 region. This is only a lower bound.
                _check((end - pos) * 8 >= ((width + 31) // 32) * ((height + 31) // 32))
            pos = end
        else:
            _check((0xE0 <= marker <= 0xEF or marker == 0xFE) and not scans)
            metadata += len(payload)
            _check(metadata <= _MAX_METADATA)
        previous = marker
    _check(False)


def validate_image(data: bytes) -> str:
    """Return the validated container type without relying on a file name."""
    try:
        _check(type(data) is bytes and 0 < len(data) <= MAX_ATTACHMENT)
        if data.startswith(_PNG):
            _png(data)
            return "png"
        if data.startswith(b"\xff\xd8"):
            _jpeg(data)
            return "jpeg"
    except (IndexError, ValueError, zlib.error):
        raise Refused("unsupported_image") from None
    raise Refused("unsupported_image")
