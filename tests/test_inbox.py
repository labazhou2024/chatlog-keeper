"""Offline CLI tests. All conversations and draft text are synthetic."""
from __future__ import annotations

import hashlib
import io
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from chatlog_keeper import cli, inbox
from chatlog_keeper.export import export_json


def _row(*, peer="42", owner="owner", source="qq", kind="direct", text="private-body", ts=10):
    extra = ({"chat_uid": peer, "sender_name": "Alice"} if source == "qq"
             else {"chat_room": "Team", "sender": "Bob"})
    return dict(account_id=owner, conversation_type=kind, conversation_id=peer,
                content=text, is_self=False, ts=ts, **extra)


@pytest.fixture
def call(tmp_path, capsys, monkeypatch):
    def unexpected(*args, **kwargs):
        pytest.fail("archive operation touched a client, network, or runtime state")

    monkeypatch.setattr(cli, "scavenge_private_temp_dirs", unexpected)
    monkeypatch.setattr(cli.qq_db, "QQDBReader", unexpected)
    monkeypatch.setattr(cli.wechat_db, "WeChatDBReader", unexpected)
    monkeypatch.setattr("socket.socket.connect", unexpected)
    monkeypatch.setattr("subprocess.Popen", unexpected)
    archive = tmp_path / "private-path.json"

    def run(action, *args, error=None, stdin=b""):
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(stdin), encoding="utf-8"))
        code = cli.main(["inbox", action, "--archive", str(archive), *args])
        captured = capsys.readouterr()
        assert captured.err == ""
        assert code == (1 if error else 0)
        payload = json.loads(captured.out)
        if error:
            assert payload == {"error": error}
        return payload

    def save(rows):
        export_json(rows, archive)
        return run("threads")["threads"]

    return SimpleNamespace(run=run, save=save, path=archive)


def test_examples_work_offline(call):
    examples = Path(__file__).resolve().parents[1] / "examples"
    call.path.write_bytes((examples / "inbox.json").read_bytes())
    groups = call.run("threads")["threads"]
    assert [(g["source"], g["count"]) for g in groups] == [("qq", 1), ("wechat", 2)]
    preview = call.run("draft", "--thread", groups[1]["thread"],
                       "--text-file", str(examples / "draft.txt"))
    assert preview["sent"] is False


def test_exact_scopes_separate_channels_accounts_ids_and_kinds(call):
    rows = [_row(), _row(owner="other"), _row(kind="group"),
            _row(source="wechat"), _row(source="wechat", peer="other")]
    groups = call.save(rows)
    assert len({g["thread"] for g in groups}) == 5
    assert "private-body" not in json.dumps(groups)
    for group in groups:
        page = call.run("read", "--thread", group["thread"])
        assert page["conversation"] == group
        assert len(page["messages"]) == 1
        assert page["messages"][0]["sender"] == ("Alice" if group["source"] == "qq" else "Bob")
    for token in ("42", "Team", groups[0]["thread"][:-1]):
        call.run("read", "--thread", token, error="thread_not_found")
    assert call.save([]) == []


@pytest.mark.parametrize("source", ["qq", "wechat"])
def test_resume_after_equal_timestamps_append_and_rewrite(call, source):
    first = _row(source=source, text="same")
    rows = [_row(source=source, text="end", ts=11), first, first]
    group, = call.save(rows)
    scope = ["--thread", group["thread"]]
    page = call.run("read", *scope, "--limit", "1")
    assert [r["content"] for r in page["messages"]] == ["same"]
    assert page["has_more"]
    more = call.run("read", *scope, "--after", page["cursor"])
    assert [r["content"] for r in more["messages"]] == ["same", "end"]
    assert not more["has_more"]
    assert call.run("read", *scope, "--after", more["cursor"])["messages"] == []
    rows.append(_row(source=source, text="added", ts=11))
    call.save(rows)
    update = call.run("read", *scope, "--after", more["cursor"])
    assert [r["content"] for r in update["messages"]] == ["added"]
    assert call.run("read", *scope, "--latest", "--limit", "1") == update
    rows[1] = _row(source=source, text="edited")
    call.save(rows)
    call.run("read", *scope, "--after", more["cursor"], error="invalid_cursor")
    call.save(rows[:1])
    call.run("read", *scope, "--after", more["cursor"], error="invalid_cursor")


def test_literal_search_and_cursor_scope(call, tmp_path):
    groups = call.save([_row(text="One [中文]"), _row(text="ONE [中文]"), _row(peer="43")])
    scope = ["--thread", groups[0]["thread"]]
    query = tmp_path / "query.txt"
    query.write_bytes("one [中文]\r\n".encode())
    result = call.run("read", *scope, "--query-file", str(query), "--limit", "1")
    assert result["has_more"] and result["messages"][0]["content"] == "One [中文]"
    after = ["--after", result["cursor"]]
    second = call.run("read", *scope, "--query-file", "-", *after, stdin="ONE [中文]".encode())
    assert second["messages"][0]["content"] == "ONE [中文]"
    call.run("read", *scope, *after, error="invalid_cursor")
    call.run("read", "--thread", groups[1]["thread"], *after, "--query-file", str(query),
             error="invalid_cursor")
    call.run("read", *scope, "--query-file", "-", stdin=b"  ", error="invalid_query")
    for bad in ("", "not-a-cursor", "5" * 999, "0.sha"):
        call.run("read", *scope, "--after", bad, error="invalid_cursor")
    for n in ("0", "-1", "501"):
        call.run("read", *scope, "--limit", n, error="invalid_limit")


@pytest.mark.parametrize("source", ["qq", "wechat"])
def test_draft_never_sends_or_echoes_by_default(call, source, tmp_path):
    group, = call.save([_row(source=source)])
    scope = ["--thread", group["thread"]]
    body = "  早上好🌱\r\n第二行\n".encode()
    draft = tmp_path / "正文.txt"
    draft.write_bytes(b"\xef\xbb\xbf" + body)
    saved = {p: p.read_bytes() for p in tmp_path.iterdir()}
    preview = call.run("draft", *scope, "--text-file", str(draft))
    assert preview == {"status": "preview_only", "sent": False,
                       "conversation": group, "utf8_bytes": len(body),
                       "text_sha256": hashlib.sha256(body).hexdigest()}
    output = call.run("draft", *scope, "--text-file", "-", "--show-text", stdin=body)
    assert output == {**preview, "text": body.decode()}
    assert saved == {p: p.read_bytes() for p in tmp_path.iterdir()}
    for data in (b"", b" ", b"\xff", b"nul\x00"):
        call.run("draft", *scope, "--text-file", "-", stdin=data, error="invalid_text")
    call.run("draft", *scope, "--text-file", "-", stdin=b"a" * (inbox.MAX_TEXT_BYTES + 1),
             error="text_too_large")


@pytest.mark.parametrize("row", [_row(owner="unknown"), _row(source="wechat", peer="01234567...")])
def test_draft_refuses_unresolved_targets(call, row):
    group, = call.save([row])
    call.run("draft", "--thread", group["thread"], "--text-file", "-",
             stdin=b"preview", error="unresolved_target")


@pytest.mark.parametrize("change", [
    {"account_id": ""}, {"account_id": "a\nb"}, {"conversation_type": "room"},
    {"conversation_id": "different"}, {"source": "wechat"}, {"chat_room": "ambiguous"},
    {"is_group_chat": True}, {"ts": True}, {"ts": float("nan")}, {"is_self": 1},
    {"content": []}, {"sender_name": {}}, {"extra": float("inf")},
])
def test_invalid_records_fail_closed_without_echoing_input(call, change):
    export_json([_row(), {**_row(), **change}], call.path)
    call.run("threads", error="invalid_archive")


def test_bad_file_errors_are_path_free_and_bounded(call, monkeypatch):
    call.run("threads", error="invalid_archive")
    for data in (b"{}", b"[null]", b"invalid", b"\xff", b'[{"k":0,"k":1}]',
                 b"[" * 2000 + b"]" * 2000):
        call.path.write_bytes(data)
        call.run("threads", error="invalid_archive")
    call.path.write_bytes(b"[]  ")
    monkeypatch.setattr(inbox, "MAX_ARCHIVE_BYTES", 3)
    call.run("threads", error="archive_too_large")
