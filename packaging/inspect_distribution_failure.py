"""Report where the Windows distribution gate failed, without printing data."""
from __future__ import annotations

import re
import sys
from pathlib import Path

from check_distribution import MAX_FILE, PRIVATE, audit
from PyInstaller.archive.readers import CArchiveReader


def category(match: re.Match[bytes]) -> str:
    value = match.group(0).lower()
    if bytes((58, 92)) in value or b":/" in value or value.startswith((b"/home/", b"/users/")):
        return "path-like"
    if b"@" in value:
        return "email-like"
    return "credential-like"


def summarize(label: str, data: bytes) -> None:
    for representation, payload in (("raw", data), ("zero-stripped", data.replace(bytes(1), b""))):
        hits = list(PRIVATE.finditer(payload))[:25]
        for match in hits:
            offset = match.start()
            codeview = b"RSDS" in payload[max(0, offset - 64):offset]
            offset_class = "near-CodeView" if codeview else "other-area"
            print(f"{label} {representation}: {category(match)} {offset_class} offset={offset}")


def main(path: Path) -> int:
    try:
        audit(path)
    except (OSError, ValueError):
        if not path.is_file() or path.is_symlink() or not 0 < path.stat().st_size <= MAX_FILE:
            print("Windows standalone failed the file type or size check")
            return 1
        print("Windows standalone failed the privacy check")
        data = path.read_bytes()
        summarize("whole image", data)
        try:
            archive = CArchiveReader(str(path))
        except Exception:
            print("PyInstaller archive unavailable")
            return 1
        split = archive._start_offset
        print(f"PyInstaller archive starts at byte {split}")
        summarize("launcher", data[:split])
        summarize("archive", data[split:])
        return 1
    print("Windows standalone passes the original privacy gate")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(Path(sys.argv[1])))
