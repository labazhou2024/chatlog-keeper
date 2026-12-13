# Release notes

## 0.4.0 preview · Unreleased

This source candidate adds an [offline inbox](docs/inbox.md) for QQ and WeChat
JSON exports. Try the [fictional example](examples/README.md) without logging in.
The preview cannot send messages or listen to a live client.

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

本地候选新增[微信和 QQ 离线收件箱](docs/inbox.zh.md)，修复 HTML 混合会话、
QQ 长文本截断和微信相似账号误判，改进系统通知、视频号、引用和群收款摘要。
已有备份保持原样，重新导出后才会体现导出修复。草稿仅供预览。
实时收取和真实发送仍在[规划](docs/messaging-roadmap.zh.md)中。
