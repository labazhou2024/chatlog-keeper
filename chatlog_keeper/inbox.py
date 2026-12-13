"""Read a local JSON export and preview a text draft. No client or transport."""
from __future__ import annotations

import hashlib
import json
import math
import sys
from pathlib import Path

from .export import conversation_key

MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
MAX_TEXT_BYTES = 64 * 1024
MAX_LIMIT = 500


def add_parser(sub) -> None:
    parser = sub.add_parser("inbox", help="inspect exported JSON offline (no sending)")
    actions = parser.add_subparsers(dest="action", required=True)
    threads = actions.add_parser("threads", help="list conversations without message bodies")
    read = actions.add_parser("read", allow_abbrev=False,
                              help="page or search one conversation, oldest first")
    draft = actions.add_parser("draft", allow_abbrev=False,
                               help="preview one text draft without contacting a client")
    for action in (threads, read, draft):
        action.add_argument("--archive", required=True, help="QQ or WeChat *_messages.json")
    for action in (read, draft):
        action.add_argument("--thread", required=True, help="exact thread token from inbox threads")
    read.add_argument("--limit", type=int, default=50, help="1 to 500 messages (default 50)")
    position = read.add_mutually_exclusive_group()
    position.add_argument("--after", help="resume after a cursor from this thread and query")
    position.add_argument("--latest", action="store_true", help="start with the most recent page")
    read.add_argument("--query-file", help="literal search from a UTF-8 file or - for stdin")
    draft.add_argument("--text-file", required=True, help="UTF-8 draft file or - for stdin")
    draft.add_argument("--show-text", action="store_true", help="include the draft text in stdout")


class InboxError(ValueError):
    """Only literal error codes may leave the archive reader."""


def _unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InboxError("invalid_archive")
        result[key] = value
    return result


def _load(path: str, limit: int, kind: str) -> str:
    try:
        if kind != "archive" and path == "-":
            stream = getattr(sys.stdin, "buffer", sys.stdin)
            raw = stream.read(limit + 1)
            if isinstance(raw, str):
                raw = raw.encode("utf-8")
        else:
            file = Path(path)
            if not file.is_file():
                raise InboxError(f"invalid_{kind}")
            with file.open("rb") as stream:
                raw = stream.read(limit + 1)
        if len(raw) > limit:
            raise InboxError(f"{kind}_too_large")
        text = raw.decode("utf-8-sig")
    except (OSError, UnicodeError):
        raise InboxError(f"invalid_{kind}") from None
    if not text.strip() or "\x00" in text:
        raise InboxError(f"invalid_{kind}")
    return text


def _canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False,
                      separators=(",", ":")).encode("utf-8")


def _validate(row: dict) -> None:
    if not isinstance(row, dict) or ("chat_uid" in row) == ("chat_room" in row):
        raise InboxError("invalid_archive")
    source = "qq" if "chat_uid" in row else "wechat"
    kind = row.get("conversation_type")
    if row.get("source", source) != source or kind not in ("group", "direct"):
        raise InboxError("invalid_archive")
    for key in ("account_id", "conversation_id"):
        value = row.get(key)
        if (not isinstance(value, str) or not value or value.strip() != value
                or not value.isprintable() or len(value) > 512):
            raise InboxError("invalid_archive")
    peer = row["conversation_id"]
    if source == "qq" and row["chat_uid"] != peer:
        raise InboxError("invalid_archive")
    if source == "wechat" and peer.endswith("@chatroom") != (kind == "group"):
        raise InboxError("invalid_archive")
    if row.get("is_group_chat", kind == "group") is not (kind == "group"):
        raise InboxError("invalid_archive")
    ts = row.get("ts")
    if type(ts) not in (int, float) or not math.isfinite(ts):
        raise InboxError("invalid_archive")
    if not isinstance(row.get("content"), str) or not isinstance(row.get("is_self"), bool):
        raise InboxError("invalid_archive")
    for key in ("chat_room", "sender_name", "sender"):
        if row.get(key) is not None and not isinstance(row[key], str):
            raise InboxError("invalid_archive")
    # Reject invalid Unicode and non-finite numbers even in optional fields.
    _canonical(row)


def _threads(path: str) -> dict:
    rows = json.loads(_load(path, MAX_ARCHIVE_BYTES, "archive"), object_pairs_hook=_unique_keys)
    if not isinstance(rows, list):
        raise InboxError("invalid_archive")
    groups = {}
    for row in rows:
        _validate(row)
        groups.setdefault(conversation_key(row), []).append(row)
    result = {}
    for key, records in groups.items():
        records.sort(key=lambda row: row["ts"])  # stable for same-second events
        source, owner, kind, _, peer = key
        token = hashlib.sha256(_canonical(key)).hexdigest()[:32]
        if token in result:
            raise InboxError("ambiguous_thread")
        info = {
            "thread": token, "source": source, "account_id": owner,
            "conversation_type": kind, "conversation_id": peer,
            "label": records[-1].get("chat_room") or peer,
            "count": len(records), "last_ts": records[-1]["ts"],
        }
        result[token] = (info, records)
    return result


def _read(args, records: list[dict]) -> dict:
    if not 1 <= args.limit <= MAX_LIMIT:
        raise InboxError("invalid_limit")
    query = ""
    if args.query_file is not None:
        query = _load(args.query_file, MAX_TEXT_BYTES, "query").rstrip("\r\n").casefold()
        records = [row for row in records if query in row["content"].casefold()]

    # QQ source offsets and timestamps can repeat. Bind the cursor to the
    # exact ordered prefix so an edited or rotated export cannot silently skip rows.
    digest = hashlib.sha256(_canonical(["inbox-v1", args.thread, query]))
    start = max(0, len(records) - args.limit) if args.latest else 0
    if args.after is not None:
        count, _, _ = args.after.partition(".")
        if len(count) > 10 or not count.isascii() or not count.isdecimal():
            raise InboxError("invalid_cursor")
        start = int(count)
        if start > len(records):
            raise InboxError("invalid_cursor")
    end = min(len(records), start + args.limit)
    for index in range(start):
        digest.update(_canonical(records[index]))
    if args.after is not None and args.after != f"{start}.{digest.hexdigest()}":
        raise InboxError("invalid_cursor")
    messages = []
    for row in records[start:end]:
        digest.update(_canonical(row))
        messages.append({
            "ts": row["ts"], "sender": row.get("sender_name") or row.get("sender"),
            "is_self": row["is_self"], "content": row["content"],
        })
    return {"messages": messages, "cursor": f"{end}.{digest.hexdigest()}",
            "has_more": end < len(records)}


def _draft(args, info: dict) -> dict:
    if (info["account_id"] == "unknown" or info["conversation_id"] == "unknown"
            or info["conversation_id"].endswith("...")):
        raise InboxError("unresolved_target")
    text = _load(args.text_file, MAX_TEXT_BYTES, "text")
    encoded = text.encode("utf-8")
    result = {"status": "preview_only", "sent": False, "utf8_bytes": len(encoded),
              "text_sha256": hashlib.sha256(encoded).hexdigest()}
    if args.show_text:
        result["text"] = text
    return result


def run(args) -> dict:
    try:
        threads = _threads(args.archive)
        if args.action == "threads":
            items = [info for info, _ in threads.values()]
            return {"threads": sorted(items, key=lambda item: -item["last_ts"])}
        if args.thread not in threads:
            raise InboxError("thread_not_found")
        info, records = threads[args.thread]
        result = _read(args, records) if args.action == "read" else _draft(args, info)
        return {"conversation": info, **result}
    except InboxError as exc:
        return {"error": str(exc)}
    except (ValueError, OverflowError, RecursionError):
        return {"error": "invalid_archive"}
