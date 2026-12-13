# 离线收件箱

[English](inbox.md) · [示例](../examples/README.md) · [未来的收发功能](messaging-roadmap.zh.md)

`inbox` 读取已经导出的 JSON。它不会刷新数据库、标记已读、打开客户端、修改剪贴板或发送消息。示例中的三条记录均为虚构。安装本版本源码后，在仓库根目录运行。

## 找到会话

```bash
python -m chatlog_keeper.cli inbox threads --archive examples/inbox.json
```

实际使用时把文件换为 `out/wechat_messages.json` 或 `out/qq_messages.json`。结果按最近活动倒序，包含渠道、账号、会话类型、会话 ID、最近的显示名称、消息条数和末条时间。列表省略正文，但这些字段仍然敏感。

按上面四个身份字段核对会话，复制对应的完整 `thread`。同名微信群、不同账号和 QQ 同号的好友与群各自独立。这个标识只在归档内定位会话，不能证明当前登录身份、联系人身份或发信授权。

## 阅读、搜索与续读

```bash
python -m chatlog_keeper.cli inbox read --archive examples/inbox.json --thread 7857816c94877b739c1cb9c50d146287 --limit 1
python -m chatlog_keeper.cli inbox read --archive examples/inbox.json --thread 7857816c94877b739c1cb9c50d146287 --latest --limit 1
```

第一条命令返回“明天去图书馆吗？”，第二条返回“好，上午见。”。两条记录的时间戳相同。默认按时间升序，同一时间保留文件里的次序。每页默认 50 条，可选 1 至 500 条。

- 用 `--query-file query.txt` 读取 UTF-8 搜索词，或用 `--query-file -` 从标准输入读取。按字面子串匹配，忽略大小写和搜索词末尾的换行，不解析正则表达式。
- 需要下一页时，把上次输出的 `cursor` 交给 `--after`，保持会话和搜索词一致。`--latest` 只取最后一页，不能和 `--after` 同用。
- `has_more` 只描述这次读取的文件。读到末尾之后，若文件仅追加新消息，可用该游标继续。游标校验已读的匹配记录，包括顺序和元数据。重导出、滚动时间窗、插入旧消息或修改历史内容都可能触发 `invalid_cursor`。此时应重新核对会话，再从头读取。
- `is_self` 源自导出记录。旧归档仍保留导出当时的判定。它不能用作发送成功的回执。

## 预览草稿

```bash
python -m chatlog_keeper.cli inbox draft --archive examples/inbox.json --thread dd9e688aaf5a855dffc936632b65ce6c --text-file examples/draft.txt
```

默认输出目标会话、正文字节数、正文 SHA-256、`status=preview_only` 和 `sent=false`。只有加上 `--show-text` 才输出正文。也可以用 `--text-file -` 从标准输入读到 EOF。可选的 UTF-8 BOM 会被去掉，正文的空格、换行和末尾换行均保留。无法识别的账号或仅有截断 ID 的会话不能预览。

## 输入限制和错误

目前支持带有 `account_id`、`conversation_id`、`conversation_type`、`is_self`、`ts`、`content` 以及相应 `chat_uid` 或 `chat_room` 的 JSON 数组。归档按 UTF-8 一次读入，最大 64 MiB。搜索词和草稿各限 64 KiB。旧版导出缺少身份字段时，需要使用新版本重新导出。更大的历史可缩短导出时间范围，或使用已有的 `message-stream-v1` 分页协议。

正常返回 JSON 并退出 0。输入文件或数据出错时退出 1，返回错误码，例如 `invalid_archive`、`archive_too_large`、`thread_not_found`、`invalid_cursor`、`invalid_text`、`unresolved_target`。参数语法错误退出 2。请将归档、查询文件、草稿、游标和输出保存在私人目录中，避免把它们放入代码仓库或日志。
