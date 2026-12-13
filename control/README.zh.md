# chatlog-control 离线草稿核对

[English](README.md) · [读取本地记录](../docs/receive.zh.md)

这个可选工具只读取指定文件，无法发送消息或操作聊天客户端。它不访问聊天数据库，也不保存发送日志。

## 试用合成示例

使用 Python 3.9 或更高版本，在仓库根目录单独安装。以下示例无需登录。

```bash
python -m pip install ./control
chatlog-control capabilities
chatlog-control preview --redact --request-file examples/demo-target.json --text-file examples/draft.txt
chatlog-control compare --request-file examples/demo-target.json --text-file examples/draft.txt --window-file examples/readback.ndjson
```

工具只有以上三个命令。`capabilities` 返回 `mode=offline` 和 `can_send=false`。
示例预览返回 `status=preview_only` 和 `sent=false`。随附的窗口里恰有一条记录与草稿匹配，因此比对返回 `status=local_match` 和 `submitted=false`。

## 准备草稿

把[示例](../examples/demo-target.json)中的四个字段放进私有 UTF-8 文件，用 `--request-file` 指定。
`source` 取 `wechat` 或 `qq`，`conversation_type` 取 `direct` 或 `group`。
`account_id` 和 `conversation_id` 必须填写完整标识。微信群 ID 以 `@chatroom` 结尾。

`preview` 和 `compare` 每次选用一项内容参数。

| 参数 | 检查范围 |
|---|---|
| `--text-file` | UTF-8 文本，最多 64 KiB。移除可选 BOM，保留空格与换行 |
| `--file` | 一个普通文件，最多 16 MiB。用文件名、字节数和内容摘要识别附件 |
| `--image` | 一张静态 PNG 或 8 位顺序或渐进 JPEG，最多 16 MiB。检查尺寸、容器边界和尾随字节 |

图片单边最多 16,384 像素，总计最多 2,400 万像素，元数据上限 1 MiB。结构检查无法发现所有解码错误，也不会清除原图中的 EXIF 或画面中的个人信息。

文本草稿可通过 `--context-file` 读取私有 UTF-8 JSON，把引用和群成员标识留在命令历史之外。按需省略其中一项。群聊草稿的上下文文件示例如下。

```json
{"reply_to":"demo-message","mentions":["demo-member"]}
```

预览和比对时使用同一份上下文。也可用 `--reply-to` 和可重复的 `--mention` 指定最多 16 位不同的群成员。内联参数不能与上下文文件混用。

默认预览会显示会话标识、内容摘要和文件名等敏感信息。`--redact` 隐去这些字段。`--show-text` 会显示正文，不能与 `--redact` 同用。请妥善保存输入文件、窗口文件和终端输出。

## 理解比对结果

用 `--window-file` 指定 `chatlog-keeper receive` 的单个完整窗口。文件需为 UTF-8 NDJSON，最多 40 MiB、10,000 条记录。最后一行须为 `window_end`，渠道、会话和计数必须一致。

- `local_match`（退出 0）要求恰有一条本人记录匹配，并具备原生消息 ID。文本须逐字相同。
- `inconclusive`（退出 3）涵盖无匹配、多条匹配或证据不足。引用和群提及分别要求一致的 `reply_to` 和有序 `mentions`。附件要求 `attachment_meta` 中有 `kind`、`filename`、字节数 `size` 和独立获取的 `sha256`。读取器可能没有这些字段，仅凭显示摘要无法确认。
- 输入错误或窗口损坏退出 1，命令行参数错误退出 2。

文件可以被修改，历史消息也可能碰巧与新草稿相同。本地匹配不能证明这份草稿已发送、已送达或已读。
