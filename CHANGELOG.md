# Release notes

## 1.0.0 · Release candidate under review

This source candidate adds an [offline inbox](docs/inbox.md) for QQ and WeChat
JSON exports. Try the [fictional example](examples/README.md) without logging in.
The archive CLI and optional companion both work offline. Neither sends messages.

- `receive` and `watch` report one account and conversation from the existing
  local message stream. A successful window only covers locally visible messages.
- [Local folder discovery](docs/locate.zh.md) addresses the relocation use case in
  [#32](https://github.com/labazhou2024/chatlog-keeper/pull/32). Choose the search
  folder explicitly. Both readers accept `--data-root` and keep resume state
  separate across explicit roots. Existing default watch state stays valid.
- [Snapshot consistency and I/O](docs/snapshot-performance.md) improve how
  file sets are copied and checked. This independently addresses part of the
  performance concern from [#33](https://github.com/labazhou2024/chatlog-keeper/pull/33).
- The separately installed [chatlog-control](control/README.md) offers three
  commands. `capabilities` reports `mode=offline` and `can_send=false`. `preview`
  checks a draft and `compare` looks for a matching record in one completed
  local window. A match cannot establish delivery.
- Keep reply and group member IDs in a private context file. Use
  `preview --redact` to omit IDs, file names and hashes. File comparisons
  require a matching byte count and SHA-256. Image previews check PNG and JPEG
  structure, dimensions and trailing data. Try the [offline example](control/README.md).
- Release uploads now check for common private file types and sensitive strings.
  The release description links to this reviewed file.

- List conversations, page through one thread, search for text, resume after
  appended records and preview a UTF-8 draft. Keep output private.
- HTML separates accounts, same-name conversations and QQ groups sharing
  a number with a friend. Renames retain the latest title within a conversation.
- The QQ exporter preserves long decoded text and surrounding whitespace.
  WeChat no longer treats an arbitrary prefix of the account ID as the sender's
  own identity. Re-export to update an old archive. Existing files are unchanged.
- WeChat system notices, Channels posts, quoted replies and group bills have
  richer summaries. Thanks to [@LonglongLab](https://github.com/LonglongLab) for
  [#30](https://github.com/labazhou2024/chatlog-keeper/pull/30) and
  [#31](https://github.com/labazhou2024/chatlog-keeper/pull/31). The candidate
  also bounds template expansion and guards against ambiguous member and payment data.

### Upgrade notes

The JSON export stays an array. Very old files missing typed identities can
still be opened directly but need a fresh export for inbox operations. The
existing streaming and participant protocols keep their current names and
schemas. The CLI has no new runtime dependency. See the [Linux setup](docs/linux.md)
for source installation when a release has no Linux binary.

### 中文摘要

本地候选新增[微信和 QQ 离线收件箱](docs/inbox.zh.md)和[单会话增量读取](docs/receive.zh.md)，修复 HTML 混合会话、
QQ 长文本截断和微信相似账号误判，改进系统通知、视频号、引用和群收款摘要。
已有备份保持原样，重新导出后才会体现导出修复。草稿仅供预览。
另装的 [chatlog-control](control/README.zh.md) 仅提供 `capabilities`、`preview` 和 `compare`。
支持文本、引用、群提及、图片和文件的离线预览与比对。两个程序均不发送消息，本地匹配无法证明送达。
详见[本地记录与草稿](docs/messaging-roadmap.zh.md)。
