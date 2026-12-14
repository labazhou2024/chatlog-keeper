"""Stop uploads on suspicious files or recognizable private data. Never print matches."""
from __future__ import annotations

import codecs
import re
import sys
import tarfile
from pathlib import Path, PurePosixPath

MAX_FILE = 256 * 1024 * 1024
MAX_ARCHIVE = 128 * 1024 * 1024
PRIVATE = re.compile(
    rb"(?i)(?:[a-z]:[\\/]+users[\\/]+|/(?:home|users)/)"
    rb"(?!(?:tester|runner(?:admin)?|<user>)(?:[\\/]|[\"'\x00]))[a-z0-9_.@\x80-\xff-]+"
    rb"|[a-z0-9_.+-]{1,64}@(?:gmail|outlook|qq|163)\.com\b"
    rb"|(?:github_pat_|gh[pousr]_)[a-z0-9_]{25,}"
    rb"|-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----"
    rb"|(?:sk-proj-|sk-)[a-z0-9_-]{32,}"
)
# Each alternative in PRIVATE has a fixed anchor. Avoid decoding large binary
# files at alignments that cannot contain an encoded match.
_UTF16_ANCHORS = (
    "/home/", "/users", "\\users", "@gmail.com", "@outlook.com", "@qq.com",
    "@163.com", "github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_",
    "sk-", "PRIVATE KEY-----",
)
_UTF16_PREFILTERS = tuple(
    (encoding, re.compile(
        b"|".join(re.escape(anchor.encode(encoding)) for anchor in _UTF16_ANCHORS),
        re.IGNORECASE,
    ))
    for encoding in ("utf-16-le", "utf-16-be")
)
FORBIDDEN = (".db", ".db-shm", ".db-wal", ".sqlite", ".sqlite3", ".key", ".pem",
             ".env", ".pyc", ".log", ".watch.json", ".scope.json", ".desktop-profile.json",
             ".draft.txt", ".context.json", ".window.ndjson", ".window.jsonl",
             "_messages.json", "_messages.html")


def _has_utf16_private(data: bytes) -> bool:
    for encoding, pattern in _UTF16_PREFILTERS:
        checked_alignments = set()
        for marker in pattern.finditer(data):
            alignment = marker.start() % 2
            if alignment in checked_alignments:
                continue
            checked_alignments.add(alignment)
            # Decode code units at this alignment. Keep whole NUL code points
            # so strings in adjacent executable records stay separate.
            decoded = codecs.decode(memoryview(data)[alignment:], encoding, "replace")
            if PRIVATE.search(decoded.encode("utf-8")):
                return True
            del decoded
            if len(checked_alignments) == 2:
                break
    return False


def check(name, data):
    path = PurePosixPath(name)
    if (path.is_absolute() or ".." in path.parts or "\\" in name or ":" in name
            or set(path.parts) & {".git", ".venv", "__pycache__", "private"}
            or name.lower().endswith(FORBIDDEN)):
        raise ValueError("unexpected file")
    if PRIVATE.search(name.encode()) or PRIVATE.search(data) or _has_utf16_private(data):
        raise ValueError("review required")


def audit(path):
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= MAX_FILE:
        raise ValueError("unexpected input")
    if not path.name.endswith(".tar.gz"):
        check(path.name, path.read_bytes())
        return
    total = 0
    names = set()
    with tarfile.open(path, "r:gz") as archive:
        for member in archive:
            total += member.size
            if total > MAX_ARCHIVE or member.name in names or len(names) >= 10000:
                raise ValueError("invalid bundle")
            names.add(member.name)
            if member.isdir():
                check(member.name, b"")
                continue
            if not member.isfile():
                raise ValueError("unexpected entry")
            check(member.name, archive.extractfile(member).read())
    if not total:
        raise ValueError("empty bundle")


def main(args):
    try:
        if not args:
            return 2
        for name in args:
            path = Path(name)
            if path.is_dir() and not path.is_symlink():
                files = list(path.iterdir())
                if not files:
                    return 1
                for file in files:
                    audit(file)
            else:
                audit(path)
    except Exception:
        print("Distribution privacy check failed. Inspect inputs privately.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
