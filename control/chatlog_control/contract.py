"""Canonical, bounded payloads for local draft comparison."""
from __future__ import annotations

import base64
import hashlib
import json
import stat
import unicodedata
from pathlib import Path

MAX_TEXT = 64 * 1024
MAX_ATTACHMENT = 16 * 1024 * 1024
SCOPE = {"source", "account_id", "conversation_type", "conversation_id"}


class Refused(Exception):
    """Use only fixed, non-identifying errors at CLI boundaries."""


def require(condition, code="invalid_request"):
    if not condition:
        raise Refused(code)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def encode(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"),
                      sort_keys=True, allow_nan=False).encode("utf-8")


def decode(raw: bytes) -> dict:
    def unique(items):
        obj = dict(items)
        require(len(items) == len(obj))
        return obj

    obj = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique)
    require(type(obj) is dict)
    encode(obj)
    return obj


def load(path: str, limit: int) -> bytes:
    file = Path(path)
    meta = file.lstat()
    require(stat.S_ISREG(meta.st_mode) and 0 < meta.st_size <= limit, "invalid_input_file")
    require(not getattr(meta, "st_file_attributes", 0) & 0x400, "invalid_input_file")
    with file.open("rb") as stream:
        data = stream.read(limit + 1)
    require(len(data) == meta.st_size, "input_changed")
    return data


def identifier(value) -> bool:
    return (type(value) is str and 0 < len(value) <= 512 and value == value.strip()
            and value.isprintable() and value != "unknown" and not value.endswith(("...", "…")))


def scope_from(value) -> dict:
    require(type(value) is dict and set(value) == SCOPE)
    require(all(identifier(x) for x in value.values()))
    require(value["source"] in ("wechat", "qq"))
    require(value["conversation_type"] in ("direct", "group"))
    if value["source"] == "wechat":
        require(value["conversation_id"].endswith("@chatroom") ==
                (value["conversation_type"] == "group"))
    return value


def target(path: str) -> dict:
    return scope_from(decode(load(path, MAX_TEXT)))


def prepare(args) -> dict:
    """File names always come from explicit CLI arguments, never a message or scope."""
    scope = target(args.request_file)
    item = {"scope": scope}
    reply, mentions = args.reply_to, args.mention
    context = getattr(args, "context_file", None)
    if context is not None:
        require(reply is None and mentions is None and args.text_file, "invalid_context")
        metadata = decode(load(context, MAX_TEXT))
        require(metadata and set(metadata) <= {"reply_to", "mentions"}, "invalid_context")
        reply, mentions = metadata.get("reply_to"), metadata.get("mentions")
        require("reply_to" not in metadata or identifier(reply), "invalid_context")
        require("mentions" not in metadata or type(mentions) is list and mentions, "invalid_context")
    if args.text_file:
        body = load(args.text_file, MAX_TEXT).decode("utf-8-sig")
        require(body.strip() and "\x00" not in body, "invalid_text")
        require(all(unicodedata.category(c) not in ("Cc", "Cs") or c in "\t\r\n"
                    for c in body), "invalid_text")
        item.update(kind="text", text=body)
        if reply is not None:
            require(identifier(reply))
            item["reply_to"] = reply
        if mentions:
            require(scope["conversation_type"] == "group" and len(mentions) <= 16)
            require(all(identifier(v) for v in mentions)
                    and len(set(mentions)) == len(mentions))
            item["mentions"] = mentions
    else:
        require(args.reply_to is None and not args.mention)
        path = args.image or args.file
        require(path)
        data = load(path, MAX_ATTACHMENT)
        name = Path(path).name
        require(identifier(name) and not any(c in name for c in "/\\:"))
        if args.image:
            from .media import validate_image
            validate_image(data)
        item.update(kind="image" if args.image else "file", name=name,
                    content_base64=base64.b64encode(data).decode("ascii"))
    return item


def preview(item: dict, show_text: bool = False) -> dict:
    summary = {k: v for k, v in item.items() if k not in ("text", "content_base64")}
    if item["kind"] == "text":
        data = item["text"].encode("utf-8")
        if show_text:
            summary["text"] = item["text"]
    else:
        data = base64.b64decode(item["content_base64"])
    return dict(summary, size=len(data), content_sha256=digest(data),
                payload_sha256=digest(encode(item)))
