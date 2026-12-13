# Offline inbox

[中文](inbox.zh.md) · [Examples](../examples/README.md)

Use `inbox` with exported JSON. It never opens a chat client, refreshes a database,
marks a conversation read, changes the clipboard or sends a message. The three
messages in the example are fictional. Run from a checkout after installing this revision.

```bash
python -m chatlog_keeper.cli inbox threads --archive examples/inbox.json
python -m chatlog_keeper.cli inbox read --archive examples/inbox.json --thread 7857816c94877b739c1cb9c50d146287 --limit 1
python -m chatlog_keeper.cli inbox draft --archive examples/inbox.json --thread dd9e688aaf5a855dffc936632b65ce6c --text-file examples/draft.txt
```

## Select a conversation

Use your own `out/qq_messages.json` or `out/wechat_messages.json` for subsequent
queries. The list is ordered by most recent activity. Verify the source, account,
conversation type and conversation ID, then copy the full `thread` value. Different
accounts, namesakes and QQ group/direct collisions remain separate. The token
selects archive records only. It does not establish live account identity or consent.
The list omits messages but includes sensitive identifiers, labels, counts and last activity.

## Read, search and resume

- `read` returns messages in ascending timestamp order. Ties retain file order.
  The example has two messages in the same second. The first page above returns
  the invitation. Adding `--latest` selects the reply. The default limit is 50, range 1–500.
- `--query-file PATH` accepts a UTF-8 literal substring. Use `-` for stdin.
  Search ignores case and strips trailing line breaks from the query.
- Pass the returned `cursor` to `--after` with the same thread and query. Omit
  `--latest` when resuming. `has_more` describes the file at read time. Even the last
  cursor can resume after an append. The cursor binds the ordered prefix of
  matching rows, including metadata. If an export rotates or changes, check
  the selected conversation and restart on `invalid_cursor`.
- `is_self` reflects the original export. It cannot confirm a send.

## Preview text

`draft` accepts a UTF-8 file or `--text-file -` for stdin through EOF. It removes an
optional BOM and preserves whitespace and line endings. The result includes the
conversation, UTF-8 byte count, SHA-256 of the text, `status=preview_only` and
`sent=false`. Only `--show-text` echoes the body. Unknown accounts and truncated
conversation IDs cannot be draft targets.

## Limits and errors

Input is a UTF-8 JSON array with `account_id`, `conversation_id`, `conversation_type`,
`is_self`, `ts`, `content` and the source's `chat_uid` or `chat_room`. Export older
archives again if their identity fields are missing. The whole file is read into memory,
up to 64 MiB. Use shorter exports or the existing `message-stream-v1` protocol for
larger histories. Queries and drafts are each limited to 64 KiB.

Success returns JSON and exit code 0. File or data errors return exit code 1 and
a JSON error code such as `invalid_archive`, `archive_too_large`, `thread_not_found`,
`invalid_cursor`, `invalid_text` or `unresolved_target`. CLI syntax errors exit 2.
Keep archives, drafts, queries, cursors and output in a private location outside
your repository and logs.
