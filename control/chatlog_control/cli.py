"""Inspect one local draft. No client integrations or delivery commands."""
from __future__ import annotations

import argparse
import json

from .comparison import compare
from .contract import MAX_ATTACHMENT, MAX_TEXT, Refused, prepare, preview


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, '{"error":"invalid_arguments"}\n')


class SingleValue(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            parser.error("duplicate argument")
        setattr(namespace, self.dest, values)


def parser():
    cli = Parser(prog="chatlog-control", allow_abbrev=False,
                 description="Preview drafts and compare local records offline. Cannot send messages.")
    commands = cli.add_subparsers(dest="op", required=True)
    commands.add_parser("capabilities", allow_abbrev=False, help="list offline features")
    for name, help_text in (
        ("preview", "inspect a draft without contacting any client"),
        ("compare", "compare a draft with one completed local receive window"),
    ):
        cmd = commands.add_parser(name, help=help_text, allow_abbrev=False)
        cmd.add_argument("--request-file", action=SingleValue, required=True,
                         help="UTF-8 JSON conversation scope")
        content = cmd.add_mutually_exclusive_group(required=True)
        content.add_argument("--text-file", action=SingleValue, help="UTF-8 text, preserving line breaks")
        content.add_argument("--file", action=SingleValue, help="one ordinary file, up to 16 MiB")
        content.add_argument("--image", action=SingleValue, help="one PNG or JPEG, up to 16 MiB")
        cmd.add_argument("--reply-to", action=SingleValue, help="native message ID within this conversation")
        cmd.add_argument("--mention", action="append", help="exact member ID in this group")
        cmd.add_argument("--context-file", action=SingleValue,
                         help="private JSON with reply_to or mentions, instead of inline IDs")
        if name == "compare":
            cmd.add_argument("--window-file", action=SingleValue, required=True,
                             help="one complete UTF-8 receive window in NDJSON format")
        if name == "preview":
            detail = cmd.add_mutually_exclusive_group()
            detail.add_argument("--show-text", action="store_true", help="include sensitive text in stdout")
            detail.add_argument("--redact", action="store_true", help="omit identifiers, names and hashes")
    return cli


def run(args):
    if args.op == "capabilities":
        return {"mode": "offline", "can_send": False, "sources": ["wechat", "qq"],
                "operations": ["preview", "compare"], "max_text_bytes": MAX_TEXT,
                "max_attachment_bytes": MAX_ATTACHMENT}
    if args.op not in ("preview", "compare"):
        raise Refused("invalid_arguments")
    item = prepare(args)
    if args.op == "compare":
        return compare(item, args.window_file)
    fields = preview(item, args.show_text)
    if args.redact:
        fields = dict(source=item["scope"]["source"], kind=item["kind"], size=fields["size"],
                      reply="reply_to" in item, mentions=len(item.get("mentions", [])))
    return {"status": "preview_only", "sent": False, **fields}


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        result = run(args)
    except Refused as exc:
        result = {"error": str(exc)}
    except KeyboardInterrupt:
        result = {"error": "cancelled"}
    except Exception:
        result = {"error": "operation_failed"}
    # Keep JSON portable even when redirected through a legacy Windows console.
    print(json.dumps(result, ensure_ascii=True, separators=(",", ":")))
    if "error" in result:
        return 1
    return 3 if result.get("status") == "inconclusive" else 0


if __name__ == "__main__":
    raise SystemExit(main())
