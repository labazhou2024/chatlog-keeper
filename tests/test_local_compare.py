"""A local comparison can never confirm delivery, send, or change journal state."""
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from chatlog_keeper import cli as keeper
from control.chatlog_control import cli
from control.chatlog_control.contract import encode


def test_public_example(capsys):
    examples = Path(__file__).resolve().parents[1] / "examples"
    assert cli.main(["compare", "--request-file", str(examples / "demo-target.json"),
                     "--text-file", str(examples / "draft.txt"),
                     "--window-file", str(examples / "readback.ndjson")]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "local_match"


@pytest.fixture
def comparison(tmp_path, capsys, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Unexpected client or journal access")

    monkeypatch.setattr("subprocess.Popen", forbidden)
    monkeypatch.setattr("socket.socket.connect", forbidden)
    monkeypatch.setattr(keeper, "_message_stream_reader", forbidden)
    monkeypatch.setattr(keeper, "scavenge_private_temp_dirs", forbidden)
    scope = dict(source="wechat", account_id="demo-owner", conversation_type="group",
                 conversation_id="sample@chatroom")
    target = tmp_path / "example.scope.json"
    window = tmp_path / "example.window.ndjson"
    body = tmp_path / "example.draft.txt"
    body.write_bytes("演示第一行\r\n第二行".encode())
    context = tmp_path / "example.context.json"
    row = dict(sender_wxid=scope["account_id"], is_self=True, server_id="synthetic-row",
               msg_type=1, ts=102, content=body.read_bytes().decode(), source_offset="wechat_server:synthetic-row")
    frame = dict(event="message", source="wechat", event_id="e" * 64, direction="unknown", record=row)
    end = dict(event="window_end", source="wechat", since=100, until=103,
               coverage="local_only", emitted=1, records=1)

    def run(*extra, code=0, op="compare", frames=None, kind="text-file"):
        target.write_bytes(encode(scope))
        args = [op, "--request-file", str(target), "--" + kind, str(body), *extra]
        if op == "compare":
            args.extend(["--window-file", str(window)])
            if frames is not None:
                window.write_bytes(b"".join(encode(f) + b"\n" for f in frames))
            elif not window.exists():
                for key in ("account_id", "conversation_type", "conversation_id"):
                    row.setdefault(key, scope[key])
                window.write_bytes(encode(frame) + b"\n" + encode(end) + b"\n")
        assert cli.main(args) == code
        output = capsys.readouterr()
        assert not output.err
        if op == "compare" or "--redact" in args:
            for private in ("demo-owner", "sample@", "synthetic-row", "example.", "private"):
                assert private not in output.out
        return json.loads(output.out)

    return SimpleNamespace(run=run, scope=scope, row=row, frame=frame, end=end,
                           body=body, window=window, context=context, target=target)


def test_qq_self_receive_to_compare(comparison, capsys, monkeypatch):
    case = comparison
    case.scope.update(source="qq", account_id="42", conversation_id="42", conversation_type="direct")
    case.target.write_bytes(encode(case.scope))
    record = dict(case.scope, sender_qq=42, chat_uid="42", msg_id=12, ts=102,
                  content=case.row["content"], source_offset="qq_db:42:direct:12")
    page = SimpleNamespace(records=[record], has_more=False, cursor_after=None)
    reader = SimpleNamespace(iter_message_dict_pages=lambda *a, **kw: iter([page]))
    monkeypatch.setattr(keeper, "_message_stream_reader", lambda *a, **kw: reader)
    assert keeper.main(["receive", "--since", "100", "--until", "103",
                        "--request-file", str(case.target)]) == 0
    case.window.write_bytes(capsys.readouterr().out.encode())
    assert case.run() == {"status": "local_match", "coverage": "local_only",
                          "kind": "text", "submitted": False}


@pytest.mark.parametrize("delta", [
    {"sender_wxid": "someone-else"}, {"server_id": None}, {"is_self": False},
    {"is_self": 1}, {"server_id": "0"}, {"msg_type": 49}, {"msg_type": True},
    {"content": "other"}, {"reply_to": "unrequested"}, {"mentions": ["someone"]},
])
def test_unproven_match(comparison, delta):
    comparison.row.update(delta)
    assert comparison.run(code=3)["status"] == "inconclusive"


@pytest.mark.parametrize("delta", [
    {"account_id": "other"}, {"conversation_type": "direct"}, {"conversation_id": "other"},
    {"ts": 99}, {"chat_uid": "other"}, {"decode_status": "unreadable"}, {"is_group_chat": False},
    {"chat_kind": "friend"}, {"source_offset": ""}
])
def test_invalid_evidence_window(comparison, delta):
    comparison.row.update(delta)
    assert comparison.run(code=1) == {"error": "invalid_window"}


def test_duplicate_and_incomplete_windows(comparison):
    c = comparison
    assert c.run()["status"] == "local_match"
    assert c.run(frames=[c.frame], code=1)["error"] == "invalid_window"
    end = dict(c.end, emitted=2, records=2)
    assert c.run(frames=[c.frame, c.frame, end], code=1)["error"] == "invalid_window"
    second = dict(c.frame, event_id="f" * 64, record=dict(c.row, server_id="second"))
    assert c.run(frames=[c.frame, second, end], code=3)["status"] == "inconclusive"
    assert c.run(frames=[c.frame, dict(c.end, records=2)], code=1)["error"] == "invalid_window"


@pytest.mark.parametrize("bad", [{}, {"reply_to": None}, {"mentions": []}, {"mentions": "opaque"},
                                 {"mentions": ["m", "m"]}, {"driver": "untrusted"}])
def test_invalid_private_context(comparison, bad):
    c = comparison
    c.context.write_bytes(encode(bad))
    assert "error" in c.run("--context-file", str(c.context), op="preview", code=1)


def test_explicit_reply_and_mention_identity(comparison):
    c = comparison
    metadata = dict(reply_to="synthetic-row-0", mentions=["private-member"])
    c.context.write_bytes(encode(metadata))
    args = ["--context-file", str(c.context)]
    assert c.run(*args, "--redact", op="preview") == dict(
        source="wechat", kind="text", size=len(c.body.read_bytes()), reply=True, mentions=1,
        status="preview_only", sent=False)
    assert c.run(*args, "--mention", "extra", op="preview", code=1)["error"] == "invalid_context"
    assert c.run(*args, code=3)["status"] == "inconclusive"
    c.row.update(metadata, msg_type=49)
    assert c.run(*args, frames=[c.frame, c.end])["status"] == "local_match"
    c.row.update(mentions=["someone-else"])
    assert c.run(*args, frames=[c.frame, c.end], code=3)["status"] == "inconclusive"


def test_attachment_requires_size_kind_and_independent_hash(comparison):
    c = comparison
    meta = dict(kind="file", filename=c.body.name, size=len(c.body.read_bytes()))
    c.row["attachment_meta"] = meta
    assert c.run(kind="file", code=3)["status"] == "inconclusive"
    meta["sha256"] = hashlib.sha256(c.body.read_bytes()).hexdigest()
    assert c.run(kind="file", frames=[c.frame, c.end])["status"] == "local_match"
    for delta in (dict(kind="image"), dict(size=0), dict(filename="other"), dict(sha256="0"*64)):
        c.row["attachment_meta"] = dict(meta, **delta)
        assert c.run(kind="file", frames=[c.frame, c.end], code=3)["status"] == "inconclusive"
