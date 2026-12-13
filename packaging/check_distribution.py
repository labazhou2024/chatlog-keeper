"""Stop uploads on suspicious files or recognizable private data. Never print matches."""
from __future__ import annotations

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
FORBIDDEN = (".db", ".db-shm", ".db-wal", ".sqlite", ".sqlite3", ".key", ".pem",
             ".env", ".pyc", ".log", ".watch.json", ".scope.json", ".desktop-profile.json",
             ".draft.txt", ".context.json", ".window.ndjson", ".window.jsonl",
             "_messages.json", "_messages.html")


def check(name, data):
    path = PurePosixPath(name)
    if (path.is_absolute() or ".." in path.parts or "\\" in name or ":" in name
            or set(path.parts) & {".git", ".venv", "__pycache__", "private"}
            or name.lower().endswith(FORBIDDEN)):
        raise ValueError("unexpected file")
    if PRIVATE.search(name.encode()) or PRIVATE.search(data):
        raise ValueError("review required")
    if b"\x00" in data and PRIVATE.search(data.replace(b"\x00", b"")):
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
