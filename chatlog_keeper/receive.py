"""Observe one local conversation through the existing message-stream-v1 producer."""
from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from . import stream_protocol as stream
from .locate import local_directory


MAX_RECORDS = 10_000
MAX_BYTES = 32 * 1024 * 1024
MAX_STATE_BYTES = 1024 * 1024
SCOPE = ("source", "account_id", "conversation_type", "conversation_id")


class ReceiveError(Exception):
    """Only constant codes, never user-supplied text."""


def add_parsers(sub) -> None:
    for command, help_text in (
        ("receive", "read one local conversation for a fixed time window"),
        ("watch", "poll one local conversation in the foreground (Ctrl+C to stop)"),
    ):
        parser = sub.add_parser(command, allow_abbrev=False, help=help_text)
        parser.add_argument("--request-file", action="append", metavar="FILE",
                            help="UTF-8 JSON with four scope fields, or - for stdin")
        parser.add_argument("--data-root", action="append", metavar="DIRECTORY",
                            help="read this local data root instead of the default")
        for name, help_value in zip(SCOPE, ("wechat or qq", "exact account ID",
                                            "direct or group", "exact conversation ID")):
            parser.add_argument("--" + name.replace("_", "-"), action="append", help=help_value)
        parser.add_argument("--since", action="append", required=True, help="first Unix second, inclusive")
        if command == "receive":
            parser.add_argument("--once", action="store_true", help="read once (default)")
            parser.add_argument("--until", action="append", required=True, help="last Unix second, inclusive")
        else:
            parser.add_argument("--state", action="append", help="private local resume file")
            parser.add_argument("--interval", action="append", help="pause between polls, 1..3600 seconds (15)")
            parser.add_argument("--overlap", action="append", help="seconds to revisit, 1..3600 (120)")
            parser.add_argument("--max-polls", action="append", help="stop after this many windows")


def _one(values, default=None):
    if values is None:
        return default
    if len(values) != 1 or not values[0]:
        raise ReceiveError("invalid_request")
    return values[0]


def _integer(values, low=0, high=253402300799, default=None):
    value = _one(values, default)
    if not value.isascii() or not value.isdigit() or len(value) > 12 or not low <= int(value) <= high:
        raise ReceiveError("invalid_request")
    return int(value)


def _pack(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False,
                      separators=(",", ":")).encode("utf-8")


def _digest(value) -> str:
    return hashlib.sha256(_pack(value)).hexdigest()


def _unique(pairs):
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError
    return data


def _read(path, limit, error):
    try:
        if path is None:
            data = getattr(sys.stdin, "buffer", sys.stdin).read(limit + 1)
            if isinstance(data, str):
                data = data.encode("utf-8")
        else:
            if not path.is_file():
                raise ValueError
            with path.open("rb") as file:
                data = file.read(limit + 1)
        if len(data) > limit:
            raise ValueError
        result = json.loads(data.decode("utf-8-sig"), object_pairs_hook=_unique)
        if not isinstance(result, dict):
            raise ValueError
        _pack(result)
        return result
    except (OSError, ValueError, RecursionError):
        raise ReceiveError(error) from None


def _selection(args):
    scope = {key: _one(getattr(args, key)) for key in SCOPE}
    path = _one(args.request_file)
    if path:
        if any(scope.values()):
            raise ReceiveError("invalid_request")
        scope = _read(None if path == "-" else Path(path), 16384, "invalid_request")
    if (set(scope) != set(SCOPE)
            or any(not isinstance(v, str) or not v.isprintable() or not v
                   or v == "unknown" or v.endswith(("...", "…")) for v in scope.values())):
        raise ReceiveError("invalid_request")
    if scope["source"] == "wechat" and (
        scope["conversation_id"].endswith("@chatroom") != (scope["conversation_type"] == "group")
    ):
        raise ReceiveError("scope_mismatch")
    return scope


def _request(scope, start, end):
    # QQ includes its lower bound. WeChat's native time key is whole seconds
    # and excludes the lower bound. Keep both inclusive at the CLI boundary.
    return stream.parse_message_stream_request({
        "protocol": stream.PROTOCOL, "version": stream.VERSION, "source": scope["source"],
        "since_ts": start - int(scope["source"] == "wechat"), "until_ts": end,
        "scopes": [{key: scope[key] for key in SCOPE[1:]}],
        "page_size": stream.DEFAULT_PAGE_SIZE,
        "unreadable_record_policy": stream.UNREADABLE_RECORD_POLICY,
    })


class _Window:
    """Stage a bounded poll. Never expose an incomplete window as successful."""

    def __init__(self, scope, start, end, seen):
        self.scope, self.start, self.end = scope, start, end
        self.seen = dict(seen)
        self.events = []
        self.occurrences = {}
        self.records = self.pages = self.in_page = self.size = 0
        self.phase = "ready"

    def emit_payload(self, payload):
        self.emit(**payload)

    def emit(self, frame, *, protocol=stream.PROTOCOL, version=stream.VERSION, **fields):
        if protocol != stream.PROTOCOL or version != stream.VERSION:
            raise ReceiveError("invalid_stream")
        if frame == "error":
            raise stream.MessageStreamProtocolError(fields.get("code"))
        if frame in ("scope_begin", "record", "checkpoint", "scope_end") and fields.get("scope_index") != 0:
            raise ReceiveError("scope_mismatch")
        if frame in ("scope_end", "complete") and (
            fields.get("record_count") != self.records or fields.get("page_count") != self.pages
        ):
            raise ReceiveError("invalid_stream")
        if self.phase == "ready" and frame == "ready":
            if (fields.get("source") != self.scope["source"] or fields.get("scope_count") != 1
                    or fields.get("page_size") != stream.DEFAULT_PAGE_SIZE):
                raise ReceiveError("scope_mismatch")
            self.phase = "scope_begin"
        elif self.phase == "scope_begin" and frame == "scope_begin":
            self.phase = "page"
        elif self.phase == "page" and frame == "record":
            self._record(fields.get("record"))
        elif self.phase == "page" and frame == "checkpoint":
            if (fields.get("page_index") != self.pages or fields.get("record_count") != self.records
                    or type(fields.get("has_more")) is not bool
                    or (fields["has_more"] and fields.get("cursor") is None)):
                raise ReceiveError("invalid_stream")
            self.pages += 1
            self.in_page = 0
            if not fields["has_more"]:
                self.phase = "scope_end"
        elif self.phase == "scope_end" and frame == "scope_end":
            self.phase = "complete"
        elif self.phase == "complete" and frame == "complete" and fields.get("scope_count") == 1:
            self.phase = "done"
        else:
            raise ReceiveError("invalid_stream")

    def _record(self, row):
        self.records += 1
        self.in_page += 1
        if self.records > MAX_RECORDS or self.in_page > stream.DEFAULT_PAGE_SIZE:
            raise ReceiveError("window_too_large")
        if (not isinstance(row, dict) or any(row.get(k) != self.scope[k] for k in SCOPE[1:])
                or row.get("source", self.scope["source"]) != self.scope["source"]
                or row.get("chat_uid", self.scope["conversation_id"]) != self.scope["conversation_id"]
                or ("is_group_chat" in row and row["is_group_chat"] is not
                    (self.scope["conversation_type"] == "group"))):
            raise ReceiveError("scope_mismatch")
        if row.get("decode_status") == "unreadable":
            raise ReceiveError("unreadable_record")
        ts, offset = row.get("ts"), row.get("source_offset")
        if (type(ts) not in (int, float) or not self.start <= ts <= self.end
                or not isinstance(offset, str) or not offset
                or not isinstance(row.get("content"), str)):
            raise ReceiveError("invalid_record")
        # Include content to surface changes at a reused locator. An export
        # fallback can be identical for two same-second WeChat messages.
        identity = [self.scope, offset, float(ts), row.get("msg_id"), row.get("sender_wxid"),
                    row.get("sender_uid"), row.get("sender_qq"),
                    row.get("msg_type"), row["content"]]
        event_id = _digest(identity)
        if self.scope["source"] == "wechat" and offset.startswith("wechat_export:"):
            n = self.occurrences.get(event_id, 0)
            self.occurrences[event_id] = n + 1
            event_id = _digest([event_id, n])
        size = len(_pack({"protocol": stream.PROTOCOL, "version": stream.VERSION,
                          "frame": "record", "scope_index": 0, "record": row}))
        if size > stream.MAX_FRAME_BYTES:
            raise ReceiveError("frame_too_large")
        self.size += size
        if self.size > MAX_BYTES:
            raise ReceiveError("window_too_large")
        if event_id not in self.seen:
            self.seen[event_id] = ts
            self.events.append(_pack({"event": "message", "event_id": event_id,
                                      "source": self.scope["source"], "observed_at": int(time.time()),
                                      "direction": "unknown", "record": row}))

    def publish(self):
        if self.phase != "done":
            raise ReceiveError("incomplete_window")
        for event in self.events:
            _write(event)
        _write(_pack({"event": "window_end", "source": self.scope["source"],
                      "since": self.start, "until": self.end, "observed_at": int(time.time()),
                      "coverage": "local_only", "records": self.records, "emitted": len(self.events)}))


def _write(line):
    if hasattr(sys.stdout, "buffer"):
        sys.stdout.buffer.write(line + b"\n")
    else:
        sys.stdout.write(line.decode("utf-8") + "\n")
    sys.stdout.flush()


@contextmanager
def _exclusive(path):
    """Lock a stable sibling across atomic replacements, released on process exit."""
    if path is None:
        yield
        return
    lock = path.with_name(path.name + ".lock")
    if path.is_symlink() or lock.is_symlink() or (lock.exists() and not lock.is_file()):
        raise ReceiveError("invalid_state")
    with os.fdopen(os.open(lock, os.O_RDWR | os.O_CREAT, 0o600), "r+b") as file:
        try:
            if sys.platform == "win32":
                import msvcrt
                msvcrt.locking(file.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise ReceiveError("state_busy") from None
        yield


def _resume(path, binding, since, overlap):
    if path is None or not path.exists():
        return since, {}
    data = _read(path, MAX_STATE_BYTES, "invalid_state")
    checksum = data.pop("checksum", None)
    end, seen = data.get("until"), data.get("seen")
    if (checksum != _digest(data) or data.get("version") != 1 or data.get("binding") != binding
            or type(end) is not int or end < since or not isinstance(seen, dict)
            or len(seen) > MAX_RECORDS):
        raise ReceiveError("invalid_state")
    start = max(since, end - overlap + 1)
    for key, ts in seen.items():
        if (len(key) != 64 or any(ch not in "0123456789abcdef" for ch in key)
                or type(ts) not in (int, float) or not start <= ts <= end):
            raise ReceiveError("invalid_state")
    return end, seen


def _file_identity(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


def _save(path, binding, end, seen, expected):
    data = {"version": 1, "binding": binding, "until": end, "seen": seen}
    payload = _pack({**data, "checksum": _digest(data)})
    if len(payload) > MAX_STATE_BYTES:
        raise ReceiveError("window_too_large")
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".watch-")
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(payload)
            file.flush()
            os.fsync(file.fileno())
        if _file_identity(path) != expected or path.is_symlink():
            raise ReceiveError("invalid_state")
        os.replace(tmp, path)
        return _file_identity(path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def _observe(args, run_stream):
    scope = _selection(args)
    since = _integer(args.since)
    watch = args.cmd == "watch"
    if watch:
        state = _one(args.state)
        path = Path(state) if state else None
        interval = _integer(args.interval, 1, 3600, "15")
        overlap = _integer(args.overlap, 1, 3600, "120")
        polls = _integer(args.max_polls, 1, 1_000_000) if args.max_polls else None
    else:
        path, interval, overlap, polls = None, 0, 1, 1
        until = _integer(args.until)
    _request(scope, since, since)  # Validate before creating even the lock file.
    binding_fields = [scope, since, overlap]
    root = _one(args.data_root)
    if root is not None:
        try:
            root = str(local_directory(root))
        except ValueError:
            raise ReceiveError("invalid_data_root") from None
        # Retain the original v1 binding for callers using default discovery.
        binding_fields.append(root)
    binding = _digest(binding_fields)
    with _exclusive(path):
        expected = _file_identity(path) if path is not None else None
        previous, seen = _resume(path, binding, since, overlap)
        while True:
            end = int(time.time()) if watch else until
            if end < previous:
                raise ReceiveError("invalid_window")
            start = max(since, previous - overlap + 1)
            window = _Window(scope, start, end, seen)
            token = stream.MessageStreamCancellation()
            options = {}
            if root is not None:
                try:
                    options["data_root"] = str(local_directory(root))
                except ValueError:
                    raise ReceiveError("invalid_data_root") from None
            run_stream(_request(scope, start, end), window, token, **options)
            if token():
                raise ReceiveError("cancelled")
            seen = {key: ts for key, ts in window.seen.items() if ts >= end - overlap + 1}
            if len(seen) > MAX_RECORDS:
                raise ReceiveError("window_too_large")
            window.publish()
            if path is not None:
                expected = _save(path, binding, end, seen, expected)
            if polls is not None:
                polls -= 1
                if not polls:
                    return
            previous = end
            time.sleep(interval)


def run(args, run_stream) -> int:
    try:
        _observe(args, run_stream)
        return 0
    except KeyboardInterrupt:
        code = "cancelled"
    except BrokenPipeError:
        code = "broken_pipe"
    except ReceiveError as exc:
        code = str(exc)
    except stream.MessageStreamProtocolError as exc:
        code = exc.code
    except Exception:  # Never include native exceptions, identifiers, or paths.
        code = "read_failed"
    print(json.dumps({"event": "error", "code": code}), file=sys.stderr, flush=True)
    return 130 if code == "cancelled" else 1
