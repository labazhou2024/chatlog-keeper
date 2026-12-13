"""In-memory synthetic image containers, no desktop or image library required."""
from __future__ import annotations

import zlib

import pytest

from control.chatlog_control import media
from control.chatlog_control.contract import Refused


def _chunk(kind, data=b""):
    return len(data).to_bytes(4, "big") + kind + data + zlib.crc32(kind + data).to_bytes(4, "big")


def _png(*, width=1, height=1, interlace=0, raw=bytes(4), compressed=None, extra=b""):
    # One black RGB pixel by default. Split the zlib stream across two chunks.
    header = width.to_bytes(4, "big") + height.to_bytes(4, "big") + bytes([8, 2, 0, 0, interlace])
    data = zlib.compress(raw) if compressed is None else compressed
    return (b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", header) + extra +
            _chunk(b"IDAT", data[:2]) + _chunk(b"IDAT", data[2:]) + _chunk(b"IEND"))


def _segment(marker, data):
    return bytes([255, marker]) + (len(data) + 2).to_bytes(2, "big") + data


def _jpeg(*, progressive=False, width=1, height=1, metadata=b""):
    # One gray component, all-one quantization, one-bit codes for DC zero
    # and end-of-block. The remaining bits of each scan byte are padding.
    frame = (b"\x08" + height.to_bytes(2, "big") + width.to_bytes(2, "big") +
             bytes([1, 1, 0x11, 0]))
    table = b"\x01" + bytes(16)
    prefix = (b"\xff\xd8" + metadata + _segment(0xDB, b"\0" + b"\1" * 64) +
              _segment(0xC2 if progressive else 0xC0, frame) +
              _segment(0xC4, b"\0" + table + b"\x10" + table))
    if progressive:
        scans = (_segment(0xDA, bytes([1, 1, 0, 0, 0, 0])) + b"\x7f" +
                 _segment(0xDA, bytes([1, 1, 0, 1, 63, 0])) + b"\x7f")
    else:
        scans = _segment(0xDA, bytes([1, 1, 0, 0, 63, 0])) + b"\x3f"
    return prefix + scans + b"\xff\xd9"


def _refuses(data):
    with pytest.raises(Refused, match="^unsupported_image$"):
        media.validate_image(data)


def test_valid_containers_and_all_truncations():
    for data, kind in [(_png(), "png"), (_png(interlace=1), "png"),
                       (_jpeg(), "jpeg"), (_jpeg(progressive=True), "jpeg")]:
        assert media.validate_image(data) == kind
        for cut in range(len(data)):
            _refuses(data[:cut])
        _refuses(data + b"private bytes")
        _refuses(data + data)
        _refuses(data + b"private bytes" + data[-12:])


def test_png_checks_inflation_across_output_blocks():
    # Row starts do not align to 64 KiB output chunks.
    raw = bytes((3 * 1024 + 1) * 64)
    assert media.validate_image(_png(width=1024, height=64, raw=raw)) == "png"
    bad = raw[:-3073] + b"\x05" + raw[-3072:]
    _refuses(_png(width=1024, height=64, raw=bad))


def test_png_rejects_bad_checksums_lengths_and_noncontiguous_data():
    data = _png()
    _refuses(data[:29] + bytes([data[29] ^ 1]) + data[30:])
    _refuses(data[:8] + b"\xff" * 4 + data[12:])
    _refuses(data[:47] + _chunk(b"tEXt", b"name\0value") + data[47:])
    _refuses(data[:-12] + _chunk(b"IEND", b"private"))


def test_png_rejects_malformed_and_excessive_payloads():
    compressed = zlib.compress(bytes(4))
    for image in (
        _png(width=0), _png(width=16385), _png(width=6000, height=6000),
        _png(raw=b"\x05\0\0\0"), _png(raw=bytes(3)), _png(raw=bytes(5)),
        _png(compressed=compressed[:-1]), _png(compressed=compressed + b"extra"),
        _png(compressed=compressed * 2), _png(compressed=zlib.compress(bytes(1024 * 1024))),
        _png(extra=_chunk(b"acTL", bytes(8))), _png(extra=_chunk(b"FAKE")),
        _png(extra=_chunk(b"zTXt", b"k\0\0" + zlib.compress(bytes(1024 * 1024 + 1)))),
    ):
        _refuses(image)


def test_jpeg_rejects_pseudo_frames_tables_and_empty_or_illegal_scans():
    data = _jpeg()
    for invalid in (
        b"\xff\xd8\xff\xd9", b"\xff\xd8\xffpayload\xff\xd9",
        _jpeg(width=0), _jpeg(height=16385), _jpeg(width=6000, height=6000),
        _jpeg(width=1024, height=1024),
        data[:4] + b"\xff\xff" + data[6:], data[:4] + b"\0\1" + data[6:],
        data.replace(b"\xff\xc4", b"\xff\xe1"),
        data.replace(b"\xff\xdb", b"\xff\xe1"),
        data.replace(b"\xff\xc0", b"\xff\xe1"),
        data[:-3] + b"\xff\xd9", data[:-2] + b"\xff\xd0\x7f\xff\xd9",
        data[:-2] + _segment(0xFE, b"extra") + b"\xff\xd9",
        data[:-2] + b"\xff\xff\xff",
    ):
        _refuses(invalid)


def test_jpeg_handles_segment_embedded_markers_and_stuffed_bytes():
    image = _jpeg(metadata=_segment(0xFE, b"synthetic\xff\xd9\xff\xd8"))
    assert media.validate_image(image) == "jpeg"
    # Only the container is validated, not individual entropy code words.
    assert media.validate_image(image[:-2] + b"\xff\x00\xff\xd9") == "jpeg"


def test_size_and_type_fail_closed(monkeypatch):
    for invalid in (None, "", b"", bytearray(_png()), b"GIF89a", b"\x89PNG\r\n\x1a\nfake"):
        _refuses(invalid)
    monkeypatch.setattr(media, "MAX_ATTACHMENT", 12)
    _refuses(_png())
    _refuses(_jpeg())
