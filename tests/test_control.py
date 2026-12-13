"""The public companion must remain usable without a client or transport."""
import hashlib
import json
import zlib
from pathlib import Path

import pytest

from control.chatlog_control import cli
from control.chatlog_control.contract import encode


@pytest.fixture
def draft(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("offline command attempted an external operation")

    for call in ("subprocess.Popen", "socket.socket.connect", "sqlite3.connect"):
        monkeypatch.setattr(call, forbidden)
    scope = tmp_path / "private.scope.json"
    scope.write_bytes(encode(dict(source="wechat", account_id="synthetic-owner",
                                  conversation_type="group", conversation_id="sample@chatroom")))
    body = tmp_path / "private.draft.txt"
    body.write_bytes(b"\xef\xbb\xbf" + "  hello \r\nsecond line  ".encode())
    return ["--request-file", str(scope)], body


def test_only_offline_features(draft, capsys):
    assert cli.main(["capabilities"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["mode"] == "offline" and result["can_send"] is False
    assert set(result["operations"]) == {"preview", "compare"}
    modules = {path.name for path in Path(cli.__file__).parent.glob("*.py")}
    assert modules == {"__init__.py", "cli.py", "contract.py", "comparison.py", "media.py"}


@pytest.mark.parametrize("op", ["send", "resolve", "verify", "status", "new-id"])
def test_unavailable_operations_refused_before_input(draft, capsys, monkeypatch, op):
    monkeypatch.setattr(cli, "prepare", lambda *a: pytest.fail("unexpected file read"))
    with pytest.raises(SystemExit) as error:
        cli.main([op, "--request-file", "private-target", "--driver", "private-program"])
    assert error.value.code == 2
    captured = capsys.readouterr()
    assert not captured.out and json.loads(captured.err) == {"error": "invalid_arguments"}


@pytest.mark.parametrize("extra", [
    ["--driver", "private-program"], ["--desktop-profile", "private-profile"],
    ["--request-file", "private-scope"], ["--text-file", "private-text"],
    ["--show-text", "--redact"], ["--reply-to", "first", "--reply-to", "second"],
])
def test_no_ambiguous_or_active_options(draft, capsys, extra):
    base, body = draft
    with pytest.raises(SystemExit) as error:
        cli.main(["preview", *base, "--text-file", str(body), *extra])
    assert error.value.code == 2
    captured = capsys.readouterr()
    assert not captured.out and "private" not in captured.err


def test_preview_keeps_exact_content_and_does_not_send(draft, capsys):
    base, body = draft
    args = ["preview", *base, "--text-file", str(body)]
    assert cli.main(args) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["sent"] is False and "text" not in result
    assert result["content_sha256"] == hashlib.sha256(body.read_bytes()[3:]).hexdigest()
    assert cli.main([*args, "--show-text"]) == 0
    assert json.loads(capsys.readouterr().out)["text"] == body.read_bytes()[3:].decode()
    assert cli.main([*args, "--mention", "member", "--mention", "member"]) == 1
    assert json.loads(capsys.readouterr().out) == {"error": "invalid_request"}


def test_private_context_and_inline_options_match(draft, tmp_path, capsys):
    base, body = draft
    args = ["preview", *base, "--text-file", str(body)]
    context = tmp_path / "reply.context.json"
    context.write_bytes(encode(dict(reply_to="first", mentions=["recipient"])))
    assert cli.main([*args, "--context-file", str(context)]) == 0
    original = capsys.readouterr().out
    assert cli.main([*args, "--reply-to", "first", "--mention", "recipient"]) == 0
    assert capsys.readouterr().out == original


@pytest.mark.parametrize("kind", ["file", "image"])
def test_attachment_preview(draft, tmp_path, capsys, kind):
    base, _ = draft

    def chunk(tag, data):
        return len(data).to_bytes(4, "big") + tag + data + zlib.crc32(tag + data).to_bytes(4, "big")

    path = tmp_path / "sample.png"
    path.write_bytes(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", bytes.fromhex("00000001000000010802000000"))
                     + chunk(b"IDAT", zlib.compress(bytes(4))) + chunk(b"IEND", b""))
    spec = [f"--{kind}", str(path)]
    assert cli.main(["preview", *base, *spec]) == 0
    output = capsys.readouterr().out
    meta = json.loads(output)
    assert meta["name"] == path.name and "content_base64" not in meta
    assert meta["sent"] is False and meta["content_sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    assert str(tmp_path) not in output
