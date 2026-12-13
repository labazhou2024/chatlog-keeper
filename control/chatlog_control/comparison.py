"""Compare a prepared payload with a completed receive window, without side effects."""
from __future__ import annotations

import re

from .contract import decode, identifier, load, preview, require

MAX_WINDOW = 40 * 1024 * 1024
MAX_ROWS = 10_000


def _check(condition):
    require(condition, "invalid_window")


def _self_identity(row, scope):
    if scope["source"] == "wechat":
        return row.get("sender_wxid") == scope["account_id"] and row.get("is_self") is True
    sender = row.get("sender_qq")
    if type(sender) is int and sender > 0:
        return str(sender) == scope["account_id"]
    return (sender is None or type(sender) is int and sender == 0) and row.get("sender_uid") == scope["account_id"]


def _matches(item, expected, row):
    if not _self_identity(row, item["scope"]) or row.get("is_self", True) is not True:
        return False
    if row.get("reply_to") != item.get("reply_to") or row.get("mentions", []) != item.get("mentions", []):
        return False
    attachment = row.get("attachment_meta")
    if item["kind"] == "text":
        return (attachment is None and row["content"] == item["text"]
                and (item["scope"]["source"] != "wechat"
                     or type(row.get("msg_type")) is int and row["msg_type"] == 1
                     or "reply_to" in item and row.get("msg_type") == 49))
    # Neither a displayed file name nor a textual summary identifies the bytes.
    return (type(attachment) is dict and attachment.get("kind") == item["kind"]
            and attachment.get("filename") == item["name"]
            and type(attachment.get("size")) is int and attachment["size"] == expected["size"]
            and attachment.get("sha256") == expected["content_sha256"])


def compare(item, path):
    """No driver, journal, path from a message, or automatic resend."""
    scope = item["scope"]
    expected = preview(item)
    lines = load(path, MAX_WINDOW).splitlines()
    _check(0 < len(lines) <= MAX_ROWS + 1)
    end = decode(lines.pop())
    start, finish = end.get("since"), end.get("until")
    _check(end.get("event") == "window_end" and end.get("source") == scope["source"]
           and end.get("coverage") == "local_only"
           and type(start) is int and type(finish) is int and 0 <= start <= finish
           and type(end.get("records")) is int and type(end.get("emitted")) is int
           and end["records"] == end["emitted"] == len(lines))
    matches = 0
    events, ids = set(), set()
    for line in lines:
        frame = decode(line)
        event = frame.get("event_id")
        row = frame.get("record")
        _check(frame.get("event") == "message" and frame.get("source") == scope["source"]
               and frame.get("direction") == "unknown" and type(row) is dict
               and type(event) is str and re.fullmatch("[0-9a-f]{64}", event) and event not in events)
        events.add(event)
        _check(all(row.get(k) == v for k, v in scope.items() if k != "source")
               and row.get("source", scope["source"]) == scope["source"]
               and row.get("chat_uid", scope["conversation_id"]) == scope["conversation_id"]
               and row.get("is_group_chat", scope["conversation_type"] == "group")
               is (scope["conversation_type"] == "group")
               and row.get("decode_status") != "unreadable" and type(row.get("content")) is str
               and row.get("chat_kind", "group" if scope["conversation_type"] == "group" else "friend")
               == ("group" if scope["conversation_type"] == "group" else "friend")
               and identifier(row.get("source_offset"))
               and type(row.get("ts")) in (int, float) and start <= row["ts"] <= finish)
        if not _matches(item, expected, row):
            continue
        matches += 1
        native = row.get("server_id" if scope["source"] == "wechat" else "msg_id")
        if type(native) is int and native > 0:
            native = str(native)
        if identifier(native) and native != "0":
            ids.add(native)
    return {"status": "local_match" if matches == len(ids) == 1 else "inconclusive",
            "coverage": "local_only", "kind": item["kind"], "submitted": False}
