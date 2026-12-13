# chatlog-keeper · Keep the stories behind every conversation

> Your QQ / WeChat chat history, kept on your own computer.
> *留住对话框背后的那些故事 —— 把属于你的聊天记录留在本地。*

English · [中文](README.zh.md)

> **[Download v1.0.0](https://github.com/labazhou2024/chatlog-keeper/releases/tag/v1.0.0).** Use `chatlog-keeper` to archive and read
> local records. The separately installed [chatlog-control](control/README.md)
> previews drafts and compares them with saved records offline. Neither tool
> sends messages. A local match cannot establish delivery.

For relocated data, `chatlog-keeper locate --source qq --within ./moved` checks
one chosen folder and reports relative candidates. Use `--source wechat` for
WeChat. Confirm the data root yourself before passing it to `receive` or `watch`
with `--data-root`. Start a separate watch state for each root.
[Command coverage and validation (中文)](docs/features.zh.md)

---

What truly matters was never the app — it's the stories behind every
conversation: a late-night *"get some sleep"* from family, an inside joke with
an old friend, the small moments that are only yours. Those words were written
by you and sent to you; they belong to you. **chatlog-keeper** helps you take
them out of your local chat database and keep them as a backup you can revisit
any time — entirely on your own machine, never uploaded.

## What it is

A **local, offline** tool that exports **your own** logged-in QQ / WeChat chat
history into `JSON` plus a nostalgic, self-contained `HTML` page (chat bubbles,
grouped by conversation and day — the way you remember it).

## What it is NOT

- ❌ **Not** a tool for accessing **anyone else's** data — only your own account, on your own machine.
- ❌ **No** network, **no** upload, **no** telemetry — there is not a single line of network code in the decryption path.
- ❌ **Not** cracking anyone else's encryption, **not** intruding on any server — it reads local files **on your own computer that you already have the right to access**.

## Principles

| | |
|---|---|
| 🔒 Yourself only | Exports only **your own account's** data, on **your own device** |
| 🏠 Local only | Runs entirely on your computer — **never goes online** |
| 🚫 Nothing leaves | **No upload, no collection, zero telemetry** |
| 📖 Open & auditable | Fully open source — **read every line yourself** |

## Features

- **QQ** — export your local NTQQ chat history
  ([database snapshot and authentication notes](docs/qq-snapshots.md))
- **WeChat** — export your local WeChat chat history
- **Local observations** — [receive and watch](docs/receive.zh.md) read one explicit
  conversation over a bounded window or in a foreground polling loop.
- **Optional offline review** — [preview and compare](control/README.md) text,
  replies, group mentions, images and files using only the files you specify.
- **WeChat images** — restore local `.dat` images back to `jpg` / `png`
- **Windows + macOS + Linux** — one CLI and export format on Windows 11,
  Apple Silicon Macs, and official Ubuntu/Debian WeChat / QQ clients

## Supported versions

| Platform | Source / tested client | Page-key derivation | Key flow |
|---|---|---|---|
| Windows | WeChat ≤ 4.0.x | raw-key (`enc_key` used directly) | passive memory scan |
| Windows | WeChat 4.1.10.31+ | password mode — `PBKDF2-HMAC-SHA512(enc_key, salt, 256000)` | one-time debugger |
| Windows | QQ NTQQ 9.9.x | per-DB passphrase | passive scan or one-time debugger |
| macOS arm64 | WeChat 4.1.11 (269136), 4.1.12 (269364), 4.1.13 (269579), 4.1.15 (270100/270102) | raw/password mode selected by page-1 HMAC | passive scan; active startup capture after exact signature preflight |
| macOS arm64 | QQ 6.9.95 (build 36385) | per-DB passphrase | passive scan; active only when signature preflight passes |
| Linux x86_64 | official native WeChat 4.1.13.9 (`.deb`, tested ELF identified in [Linux notes](docs/linux.md)) | password mode, page-1 HMAC verified | startup hardware breakpoint at internal WCDB KDF; requires GDB with Python support |
| Linux x86_64 | official QQ NT (`.deb`) | per-DB passphrase | child-process scan after spawn; passive often denied by Yama |

On **WeChat 4.1.10.31** (released 2026-05-27) the plaintext key was moved out of
the process heap, so a passive memory scan — what most existing tools rely on —
no longer finds it on those builds. chatlog-keeper falls back to a one-time
debugger extraction for them (see [Account-ban risk](#account-ban-risk)).

## Try it without logging in

After installing this source revision, run these commands from the repository root
with the fictional conversations in `examples/`.

```bash
python -m chatlog_keeper.cli inbox threads --archive examples/inbox.json
python -m chatlog_keeper.cli inbox read --archive examples/inbox.json --thread 7857816c94877b739c1cb9c50d146287
python -m chatlog_keeper.cli inbox draft --archive examples/inbox.json --thread dd9e688aaf5a855dffc936632b65ce6c --text-file examples/draft.txt
```

`inbox` lists conversations, searches, resumes reading and previews drafts from
exported JSON. It never connects to the chat client or sends messages. Keep
the output from your own archives out of public issues.

[Usage and limits](docs/inbox.md) · [Changes](CHANGELOG.md) · [Local records and drafts (中文)](docs/messaging-roadmap.zh.md)

## Install

Requires **Python 3.9+**.

```bash
git clone https://github.com/labazhou2024/chatlog-keeper.git
cd chatlog-keeper
python -m pip install .
```

The documentation tracks this source revision. Check the files attached to
your chosen tag. [v0.3.5](https://github.com/labazhou2024/chatlog-keeper/releases/tag/v0.3.5)
and [v0.3.7-preview](https://github.com/labazhou2024/chatlog-keeper/releases/tag/v0.3.7-preview)
include `chatlog-keeper.exe` and `chatlog-keeper-macos-arm64`. For Linux or
`inbox`, use a source revision that includes the feature. The Linux build
targets official x86_64 Ubuntu/Debian clients. The
standalone Mac and Linux builds contain their read-only helpers; a source
install compiles those tiny audited C helpers on first key scan and therefore
needs Xcode Command Line Tools on macOS or `build-essential` on Linux.
Linux WeChat's internal KDF capture also requires system GDB with Python support.

Download the executable and its matching `.sha256` file from the same
[v1.0.0 Release](https://github.com/labazhou2024/chatlog-keeper/releases/tag/v1.0.0). Verify
the original filename before running it. Use only the commands available in
that build's `--help`. Skip platforms absent from the release.

```powershell
# Windows PowerShell
$expected = (Get-Content .\chatlog-keeper.exe.sha256).Split()[0]
$actual = (Get-FileHash .\chatlog-keeper.exe -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actual -ne $expected) { throw "chatlog-keeper checksum mismatch" }
.\chatlog-keeper.exe --help
.\chatlog-keeper.exe key-identity-v1 --capabilities
.\chatlog-keeper.exe native-account-binding-v1 --capabilities
.\chatlog-keeper.exe message-stream-v1 --capabilities
.\chatlog-keeper.exe participant-directory-v1 --capabilities
```

```bash
# Apple Silicon macOS
shasum -a 256 -c chatlog-keeper-macos-arm64.sha256
chmod 755 chatlog-keeper-macos-arm64
./chatlog-keeper-macos-arm64 --help
./chatlog-keeper-macos-arm64 key-identity-v1 --capabilities
./chatlog-keeper-macos-arm64 native-account-binding-v1 --capabilities
./chatlog-keeper-macos-arm64 message-stream-v1 --capabilities
./chatlog-keeper-macos-arm64 participant-directory-v1 --capabilities
```

```bash
# Ubuntu / Debian x86_64
sha256sum -c chatlog-keeper-linux-x86_64.sha256
chmod 755 chatlog-keeper-linux-x86_64
./chatlog-keeper-linux-x86_64 --help
./chatlog-keeper-linux-x86_64 key-identity-v1 --capabilities
./chatlog-keeper-linux-x86_64 native-account-binding-v1 --capabilities
./chatlog-keeper-linux-x86_64 message-stream-v1 --capabilities
./chatlog-keeper-linux-x86_64 participant-directory-v1 --capabilities
```

The current release workflow builds a deterministic `chatlog-keeper-v*-source.tar.gz`
from the tagged commit and one canonical approved artifact descriptor per
published platform. Their adjacent `.sha256` files are verified in the same way. The
descriptors identify the same source bundle and list all four frozen local IPC
protocol capabilities, so a host can bind the downloaded executable to its exact
source.

## Usage

> Prerequisite: be logged into **your own** QQ / WeChat on this machine, so the
> tool can read the local data that belongs to you.

```bash
# 1) See what's available here and whether the key was obtained
python -m chatlog_keeper.cli probe

# 2) Export the last 30 days of QQ chats -> ./out/qq_messages.{json,html}
python -m chatlog_keeper.cli qq --days 30 --out ./out

# 3) Export the last 30 days of WeChat chats
python -m chatlog_keeper.cli wechat --days 30 --out ./out

# 4) Decrypt a folder of WeChat .dat images -> jpg/png
python -m chatlog_keeper.cli images --src "<folder of WeChat images>" --out ./out/images
```

When it's done, open `out/*_messages.html` in any browser and scroll back
through your memories.

### Getting the decryption key (usually automatic)

On export, the tool passively reads the key from your **running, logged-in**
client (read-only memory access — no injection, no hooks, no debugger attach),
caches it locally, and reuses it next time. Most of the time you do **nothing**.

Only when automatic extraction fails (common on newer WeChat 4.1.10.31+, where
the key is no longer kept in plaintext memory) do you fetch it once by hand:

```bash
# Auto (default): passive scan first (low ban risk); falls back to the debugger
# only if passive finds nothing.
python -m chatlog_keeper.cli extract-key --source wechat

# Passive only (lowest ban risk; may find nothing on WeChat 4.1.10.31+)
python -m chatlog_keeper.cli extract-key --source wechat --method passive

# Active only (newest builds; on macOS leave any "Enter WeChat" window
# untouched while automatic capture runs; unsafe configurations fail closed)
python -m chatlog_keeper.cli extract-key --source wechat --method active

# Windows starts and debugs only a fresh child under the current user; it does
# not request UAC/admin. Bundled scripts are hash-pinned and Tencent binaries
# must have a valid Authenticode signature.

# If you relocated WeChat data, pass its xwechat_files folder explicitly.
# Windows example:
python -m chatlog_keeper.cli extract-key --source wechat --method active --data-root "E:\xwechat_files"

# macOS example:
python -m chatlog_keeper.cli extract-key --source wechat --method active \
  --data-root "$HOME/Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files"

# Linux example (quit the daily client first; see docs/linux.md):
python -m chatlog_keeper.cli extract-key --source wechat --method active \
  --data-root "$HOME/Documents/xwechat_files"

# Preferred manual fallback: read exactly one key line from stdin. Paste the
# key when prompted, then send EOF (Ctrl+Z then Enter on Windows; Ctrl+D on macOS/Linux).
python -m chatlog_keeper.cli set-key --source wechat --key-stdin
python -m chatlog_keeper.cli set-key --source qq --key-stdin

# Compatibility only: --key exposes the secret in argv and shell history.
python -m chatlog_keeper.cli set-key --source wechat --key <64-hex>
python -m chatlog_keeper.cli set-key --source qq --key <16-char passphrase>
```

The key is cached locally and reused on later exports:

- Windows: `%LOCALAPPDATA%\chatlog-keeper\data\secrets\`
- macOS: `~/Library/Application Support/chatlog-keeper/secrets/`
- Linux: `$XDG_DATA_HOME/chatlog-keeper/secrets/` (usually `~/.local/share/chatlog-keeper/secrets/`)

On macOS and Linux the secrets directory is mode `0700` and each key file is `0600`.
On Windows, protected ACLs grant access only to the current user and
LocalSystem; an ACL setup or verification failure rejects the secret.
See [the macOS security and troubleshooting guide](docs/macos.md).

## Account-ban risk

In short: **exporting your own local chat history carries low ban risk** — it
does not make any unusual interaction with the server. Tencent's ban controls
target *server-side* abnormal behavior (auto-login, bulk friend-adding,
simulated message sending, repacked multi-instance clients, plugins/cheats,
fake GPS), not "reading your own data locally".

The actual risk **depends on how the key is obtained**:

| Action | Ban risk | Notes |
|---|---|---|
| Reading the local database file | Negligible (≈0) | Pure file read; no network; the server cannot perceive it |
| Passive memory scan for the key (default) | Low | Read-only process memory (no injection, no hooks, no debugger); long used by mainstream tools with no reported bans |
| Windows active extraction | Medium–high | Launches a separate debugged client and reads the key at the cipher boundary. Use only when passive fails |
| macOS active extraction | Compatibility-sensitive | Never changes the original app or disables SIP; explicit WeChat active mode loads a fixed startup observer only into its private compatible copy, requires no account switching during automatic login, and DB-HMAC verifies every candidate |

To minimize risk: prefer the default passive method; reuse the cache instead of
re-extracting; you can even quit the client and decrypt offline afterwards; and
**never** use this tool for any server-side automation (that is the real
ban-prone territory).

> Note: Tencent's actual enforcement against tools like these is mainly asking
> code-hosting platforms to **take the tool's repository down** (DMCA), not
> banning the individual user's account — that is a *project-level* risk,
> separate from your personal ban risk when exporting your own data.

## How it works (in brief)

A chat app stores your messages in a small encrypted database on your machine,
and the key needed to open it lives on your own computer once you've logged in.
This tool simply reads **your local** database, opens it with the key **on your
machine**, and exports the messages. It only ever touches files **on your own
computer that you already have the right to access**, and it never goes online.

> Decryption is page-by-page streaming (peak memory ≈ one 4 KB page), so even a
> multi-GB database is never loaded whole.

Live databases are first copied as a consistent private family (`db`, `-wal`,
`-shm`). On APFS this uses clone-copy; committed WeChat WAL frames are
HMAC-verified before being applied to the decrypted output.

## Legal & Disclaimer

Please read **[DISCLAIMER.md](DISCLAIMER.md)** before use.

In one line: this tool is for exporting and backing up **your own** chat data
for personal preservation and nostalgia; local only, never transmitted; whether
and how you use it is your own decision and responsibility, and you must comply
with the laws of your jurisdiction and the relevant terms of service. If any
rights holder has concerns, please reach out via an issue and the author will
cooperate.

## License

Released under the **[MIT License](LICENSE)** — permissive, and free for anyone to use, including in their own projects.
