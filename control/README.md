# chatlog-control

[中文指南](README.zh.md) · [Local records](../docs/receive.zh.md)

This optional offline companion reads the files you specify. It cannot send
messages or operate a chat client. It never accesses the chat database or
keeps a submission log.

## Try the fictional example

From the repository root, use Python 3.9 or later. The companion installs
separately and needs no login.

```bash
python -m pip install ./control
chatlog-control capabilities
chatlog-control preview --redact --request-file examples/demo-target.json --text-file examples/draft.txt
chatlog-control compare --request-file examples/demo-target.json --text-file examples/draft.txt --window-file examples/readback.ndjson
```

The three commands above are the entire interface. `capabilities` reports
`mode=offline` and `can_send=false`. The example preview returns
`status=preview_only` and `sent=false`. The supplied window has one matching
record, so the comparison returns `status=local_match` and `submitted=false`.

## Prepare a draft

Use a private UTF-8 `--request-file` with the same four fields as
[the example](../examples/demo-target.json). Set `source` to `wechat` or `qq`
and `conversation_type` to `direct` or `group`. Use exact `account_id` and
`conversation_id` values. A WeChat group ID ends in `@chatroom`.

Choose one content option for either `preview` or `compare`.

| Option | What is checked |
|---|---|
| `--text-file` | UTF-8, up to 64 KiB. An optional BOM is removed. Spaces and line endings are preserved. |
| `--file` | One file up to 16 MiB. The file name, byte count and content digest identify the attachment. |
| `--image` | One static PNG or 8-bit sequential or progressive JPEG up to 16 MiB. Checks include dimensions, container boundaries and trailing bytes. |

Image limits are 16,384 pixels per side, 24 million pixels overall and 1 MiB
of metadata. These checks cannot detect every decoding error. EXIF and visible
personal information remain in the original file.

For text drafts, keep reply and group member IDs out of shell history by
passing a private UTF-8 JSON file with `--context-file`. Omit unused fields.
For a group draft the file could contain

```json
{"reply_to":"demo-message","mentions":["demo-member"]}
```

Use the same context for both commands. Alternatively use `--reply-to` and
repeat `--mention` for up to 16 distinct group members. Do not mix inline IDs
with a context file.

The default preview includes private IDs, hashes and any file name.
`--redact` omits those details. `--show-text` includes the draft text and
cannot be combined with `--redact`. Keep inputs, window files and terminal
output private.

## Interpret a comparison

Pass one complete UTF-8 NDJSON window from `chatlog-keeper receive` to
`--window-file`. The limit is 40 MiB and 10,000 records. The last line must
be `window_end`. The source, conversation and counts must agree.

- `local_match` (exit 0) requires exactly one matching record attributed to
  the account with a native message ID. Text must match exactly.
- `inconclusive` (exit 3) covers absent or multiple matches and insufficient
  evidence. Replies and mentions require a matching `reply_to` and ordered
  `mentions` when present. Attachments need `kind`, `filename`, `size` and an
  independently observed `sha256` in `attachment_meta`. Readers may lack these
  fields. A displayed summary alone cannot establish a match.
- Invalid inputs, including malformed windows, exit 1. Argument errors exit 2.

Files can be edited and an old message can match a new draft. A local match
cannot prove that the draft was sent, delivered or read.
