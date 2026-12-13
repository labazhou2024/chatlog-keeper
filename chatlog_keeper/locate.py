"""Find plausible relocated stores in one explicit, bounded local directory."""
from __future__ import annotations

import os
import re
import stat
import sys
import time
from contextlib import contextmanager
from pathlib import Path


MAX_DEPTH = 4
MAX_DIRECTORIES = 2048
MAX_ENTRIES = 20_000
MAX_SECONDS = 5.0


def add_parser(sub) -> None:
    parser = sub.add_parser(
        "locate", allow_abbrev=False,
        help="list possible data roots within one local folder (metadata only)",
    )
    parser.add_argument("--source", required=True, action="append", metavar="wechat|qq")
    parser.add_argument("--within", required=True, action="append", metavar="DIRECTORY",
                        help="a narrow local folder, never an entire drive or a share")


class _Stop(Exception):
    """Only literal diagnostic codes leave this command."""


def _link(info) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & 0x0400)


def _local_volume(path: Path) -> bool:
    if os.name == "nt":
        import ctypes
        # Ask only about the supplied volume. No drive enumeration.
        return ctypes.windll.kernel32.GetDriveTypeW(path.anchor) in (2, 3, 6)
    if hasattr(os, "ST_LOCAL"):
        return bool(os.statvfs(path).f_flag & os.ST_LOCAL)
    return True


def _root(value: str) -> Path:
    if (not isinstance(value, str) or not value.strip()
            or value.replace("\\", "/").startswith("//") or "\x00" in value
            or re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value)):
        raise _Stop("invalid_within")
    path = Path(value)
    if ".." in path.parts or (path.anchor and not path.is_absolute()):
        raise _Stop("invalid_within")
    if not path.is_absolute():
        path = Path.cwd() / path
    if not path.name or (os.name == "nt" and any(
        ":" in part or part.endswith((" ", ".")) or Path(part).is_reserved()
        for part in path.parts[1:]
    )):
        raise _Stop("invalid_within")
    if os.name == "nt" and (len(path.drive) != 2 or not _local_volume(path)):
        raise _Stop("invalid_within")
    try:
        _check_chain(path)
        if os.name != "nt" and not _local_volume(path):
            raise _Stop("invalid_within")
    except OSError:
        raise _Stop("invalid_within") from None
    return path


def local_directory(value: str) -> Path:
    """Check only the supplied path and its ancestors, without enumerating children."""
    try:
        return _root(value)
    except (_Stop, OSError, ValueError, RuntimeError, OverflowError):
        raise ValueError("invalid_within") from None


def _check_chain(path: Path):
    # Resolving the supplied path first would silently accept links to other trees.
    for parent in reversed(path.parents):
        info = parent.lstat()
        if _link(info) or not stat.S_ISDIR(info.st_mode):
            raise _Stop("invalid_within")
    info = path.lstat()
    if _link(info) or not stat.S_ISDIR(info.st_mode):
        raise _Stop("invalid_within")
    return info


def _layouts(source: str, root: Path, account: str):
    if source == "wechat":
        if root.name.casefold() == "xwechat_files" and (
            account.startswith("wxid_") or len(account) > 10
        ):
            return (("db_storage", "message"),)
    elif account.isdigit() or (
        (sys.platform == "darwin" or sys.platform.startswith("linux"))
        and account not in ("global", "nt_qq")
    ):
        return (("nt_db",), ("nt_qq", "nt_db"))
    return ()


def _possible_roots(source: str, path: Path, depth: int, *, complete: bool):
    # A store root at the depth limit still needs its fixed layout checked.
    for distance in range(1, min(3, depth) + 1):
        if depth - distance > MAX_DEPTH:
            continue
        root = path.parents[distance - 1]
        account, *tail = path.parts[-distance:]
        for layout in _layouts(source, root, account):
            if tuple(tail) == (layout if complete else layout[:len(tail)]):
                yield root


def _marker(source: str, name: str) -> bool:
    if source == "qq":
        return name == "nt_msg.db"
    return re.fullmatch(r"message_[0-9]+\.db", name) is not None


@contextmanager
def _opened(path, expected, parent_fd):
    if os.name == "nt":
        info = _check_chain(path)
        if not os.path.samestat(expected, info):
            raise _Stop("incomplete_search")
        yield None
        if not os.path.samestat(info, _check_chain(path)):
            raise _Stop("incomplete_search")
        return
    # Keep descendants relative to the open parent even if the name changes.
    fd = os.open(path if parent_fd is None else path.name,
                 os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
    try:
        if not os.path.samestat(expected, os.fstat(fd)):
            raise _Stop("incomplete_search")
        yield fd
    finally:
        os.close(fd)


class _Search:
    def __init__(self, source, root, deadline):
        self.source, self.root, self.deadline = source, root, deadline
        self.directories = self.entries = 0
        self.found = set()

    def check(self):
        if (self.directories > MAX_DIRECTORIES or self.entries > MAX_ENTRIES
                or time.monotonic() >= self.deadline):
            raise _Stop("limit_exceeded")

    def visit(self, path, depth, expected, parent_fd=None):
        self.directories += 1
        self.check()
        with _opened(path, expected, parent_fd) as fd, os.scandir(path if fd is None else fd) as entries:
            for entry in entries:
                self.entries += 1
                self.check()
                info = entry.stat(follow_symlinks=False)
                if _link(info):
                    continue
                if stat.S_ISDIR(info.st_mode):
                    child = path / entry.name
                    if depth >= MAX_DEPTH and not any(
                        _possible_roots(self.source, child, depth + 1, complete=False)
                    ):
                        continue
                    # On Windows DirEntry.stat can report zero device and inode.
                    child_info = child.lstat() if fd is None else info
                    if _link(child_info) or child_info.st_dev != expected.st_dev:
                        continue
                    self.visit(child, depth + 1, child_info, fd)
                elif (stat.S_ISREG(info.st_mode) and info.st_size > 0
                      and _marker(self.source, entry.name)):
                    for root in _possible_roots(self.source, path, depth, complete=True):
                        self.found.add(root.relative_to(self.root).as_posix())
        self.check()


def run(args) -> dict:
    try:
        if len(args.source) != 1 or args.source[0] not in ("wechat", "qq") or len(args.within) != 1:
            raise _Stop("invalid_request")
        deadline = time.monotonic() + MAX_SECONDS
        root = _root(args.within[0])
        search = _Search(args.source[0], root, deadline)
        search.visit(root, 0, root.lstat())
        if not search.found:
            return {"error": "not_found"}
        return {"source": search.source, "candidates": sorted(search.found),
                "directories_checked": search.directories}
    except _Stop as exc:
        return {"error": str(exc)}
    except (OSError, ValueError, OverflowError, RuntimeError):
        return {"error": "incomplete_search"}
