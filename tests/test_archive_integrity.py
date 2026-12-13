"""Cross-account and cross-conversation regression cases using synthetic records."""
from datetime import datetime
from types import SimpleNamespace

import pytest

from chatlog_keeper import cli, qq_db
from chatlog_keeper.export import export_html


@pytest.mark.parametrize("source,label_key", [("qq", "chat_uid"), ("wechat", "chat_room")])
def test_html_separates_accounts_types_and_ids_without_disclosing_new_ids(
    tmp_path, source, label_key
):
    def row(owner, kind, peer, body, ts):
        return dict(account_id=owner, conversation_type=kind, conversation_id=peer,
                    content=body, ts=ts, **{label_key: "Team <A>"})

    messages = [
        row("owner-A", "group", "peer-A", "one", 1700000001),
        row("owner-A", "direct", "peer-A", "two", 1700000002),
        row("owner-B", "group", "peer-A", "three", 1700000003),
        row("owner-A", "group", "peer-B", "four", 1700000004),
        row("owner-A", "group", "peer-A", "five", 1700000005),
    ]
    out = tmp_path / "view.html"
    export_html(messages, out, source=source)
    html = out.read_text(encoding="utf-8")
    sections = html.split("<section class='chat'>")[1:]
    assert len(sections) == 4
    assert len({s.split("</h2>")[0] for s in sections}) == 4
    assert html.count("Team &lt;A&gt;") == 4
    assert "owner-" not in html and "peer-" not in html
    for section, words in zip(sections, [("one", "five"), ("four",), ("three",), ("two",)]):
        assert section.count("class='bubble'") == len(words)
        assert all(f">{word}</div>" in section for word in words)
    assert sections[0].index(">one<") < sections[0].index(">five<")


def test_html_keeps_renamed_conversation_together_and_supports_legacy_rows(tmp_path):
    messages = [
        {"thread_id": "t1", "chat_room": "old", "content": "first", "ts": 1700000000},
        {"thread_id": "t1", "chat_room": "new", "content": "second", "ts": 1700000001},
        {"thread_id": "t2", "chat_room": "new", "content": "other"},
        {"chat_uid": "Team", "content": "QQ"},
        {"chat_room": "Team", "content": "WeChat"},
    ]
    out = tmp_path / "legacy.html"
    export_html(messages, out)
    html = out.read_text(encoding="utf-8")
    assert html.count("<section class='chat'>") == 4
    assert ">old</h2>" not in html
    assert "t1" not in html and "t2" not in html


def test_qq_export_preserves_long_text_and_whitespace(monkeypatch):
    stamp = datetime.now()
    text = "  " + "合成文本🌱" * 600 + "\n末尾  "
    reader = qq_db.QQDBReader()
    reader.account_id = "owner"
    row = qq_db.QQMessage(timestamp=stamp, sender="123", sender_name="Alice",
                          content=text, chat_name="Team", chat_uid="456",
                          conversation_type="group", is_group_chat=True)
    monkeypatch.setattr(reader, "read_recent", lambda **kwargs: [row])
    exported = reader.read_recent_dicts(stamp.timestamp() - 1, stamp.timestamp() + 1)
    assert exported[0]["content"] == text


@pytest.mark.parametrize("owner,sender,expected", [
    ("wxid_alex", "wxid_alex", True),
    ("wxid_alex_6bAe", "wxid_alex", True),
    ("wxid_alex_6bAe", "wxid_al", False),
    ("wxid_alexandra", "wxid_alex", False),
    ("wxid_alex_extra", "wxid_alex", False),
    ("wxid_alex", None, False),
])
def test_wechat_sender_must_match_complete_id(owner, sender, expected):
    result = cli._wx_msg_to_dict(SimpleNamespace(sender=sender), self_wxid=owner)
    assert result["is_self"] is expected
