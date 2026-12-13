"""Synthetic regression tests for WeChat sysmsgtemplate nickname expansion."""
from __future__ import annotations

import sqlite3
from datetime import datetime
from typing import Optional

import pytest
import zstandard

from chatlog_keeper import wechat_db


_CONVERSATION = "synthetic-group@chatroom"
_SENDER = "wxid_synthetic_sender"


def _invite_template_xml(
    *,
    inviter: str = "SyntheticInviter",
    members: tuple[str, ...] = ("SyntheticMemberA", "SyntheticMemberB"),
    separator: Optional[str] = "、",
    template: str = '"$username$"邀请"$names$"加入了群聊',
) -> str:
    member_nodes = "".join(
        f"<member><username>wxid_member_{idx}</username>"
        f"<nickname><![CDATA[{name}]]></nickname></member>"
        for idx, name in enumerate(members, start=1)
    )
    sep_xml = "" if separator is None else f"<separator><![CDATA[{separator}]]></separator>"
    return (
        '<sysmsg type="sysmsgtemplate">'
        "<sysmsgtemplate>"
        '<content_template type="tmpl_type_profile">'
        "<plain><![CDATA[]]></plain>"
        f"<template><![CDATA[{template}]]></template>"
        "<link_list>"
        '<link name="username" type="link_profile">'
        "<memberlist>"
        f"<member><username>wxid_inviter</username><nickname><![CDATA[{inviter}]]></nickname></member>"
        "</memberlist>"
        "</link>"
        '<link name="names" type="link_profile">'
        f"<memberlist>{member_nodes}</memberlist>"
        f"{sep_xml}"
        "</link>"
        "</link_list>"
        "</content_template>"
        "</sysmsgtemplate>"
        "</sysmsg>"
    )


def _read(connection: sqlite3.Connection, reader: str):
    names = wechat_db._load_name_map(connection)
    if reader == "date":
        return wechat_db._query_messages_by_date(
            connection,
            datetime.fromtimestamp(1700000000).date(),
            names,
        )
    if reader == "since":
        return wechat_db._query_messages_since_inner(connection, 0, names)
    rows = wechat_db._query_conversation_page_rows(
        connection,
        conversation_id=_CONVERSATION,
        since_ts=0,
        until_ts=None,
        position=None,
        limit=10,
        shard_id="b" * 24,
    )
    return [
        message
        for row in rows
        if (
            message := wechat_db._wechat_message_from_page_row(
                row,
                conversation_id=_CONVERSATION,
            )
        )
        is not None
    ]


@pytest.mark.parametrize("reader", ["date", "since", "page"])
@pytest.mark.parametrize("compressed", [False, True])
@pytest.mark.parametrize("prefixed", [False, True])
def test_sysmsgtemplate_expands_across_all_readers(reader, compressed, prefixed):
    xml = _invite_template_xml(
        inviter="Alice",
        members=("Bob", "Carol"),
        separator="、",
    )
    raw = (_SENDER + ":\n" + xml) if prefixed else xml
    stored = raw.encode("utf-8")
    if compressed:
        stored = zstandard.ZstdCompressor().compress(stored)

    connection = sqlite3.connect(":memory:")
    table = wechat_db._wechat_conversation_table_name(_CONVERSATION)
    try:
        connection.execute("CREATE TABLE Name2Id (user_name TEXT)")
        connection.executemany(
            "INSERT INTO Name2Id VALUES (?)",
            [(_SENDER,), (_CONVERSATION,)],
        )
        connection.execute(
            f'CREATE TABLE "{table}" (local_type INTEGER, create_time INTEGER, '
            "real_sender_id INTEGER, message_content BLOB, server_id TEXT, packed_info_data BLOB)"
        )
        connection.execute(
            f'INSERT INTO "{table}" VALUES (?, ?, ?, ?, ?, NULL)',
            (10000, 1700000000, 1, stored, "synthetic-sys-1"),
        )
        messages = _read(connection, reader)
        assert len(messages) == 1
        assert messages[0].content == '[系统] "Alice"邀请"Bob、Carol"加入了群聊'
        assert connection.execute(f'SELECT message_content FROM "{table}"').fetchone()[0] == stored
    finally:
        connection.close()


def test_sysmsgtemplate_default_separator_and_xml_special_chars():
    xml = _invite_template_xml(
        inviter="A & B <Test>",
        members=("M1", "M2"),
        separator=None,
    )
    assert wechat_db._extract_wechat_xml(xml, 10000) == (
        '[系统] "A & B <Test>"邀请"M1、M2"加入了群聊'
    )


def test_sysmsgtemplate_single_pass_prevents_recursive_placeholder_expansion():
    xml = _invite_template_xml(
        inviter="$names$",
        members=("Bob",),
        separator="、",
    )
    assert wechat_db._extract_wechat_xml(xml, 10000) == (
        '[系统] "$names$"邀请"Bob"加入了群聊'
    )


def test_sysmsgtemplate_custom_separator():
    xml = _invite_template_xml(
        inviter="Alice",
        members=("Bob", "Carol"),
        separator=", ",
    )
    assert wechat_db._extract_wechat_xml(xml, 10000) == (
        '[系统] "Alice"邀请"Bob, Carol"加入了群聊'
    )


def test_sysmsgtemplate_falls_back_when_placeholder_incomplete_or_ambiguous():
    missing_member_xml = (
        '<sysmsg type="sysmsgtemplate"><sysmsgtemplate>'
        '<content_template type="tmpl_type_profile">'
        '<template><![CDATA["$username$"邀请"$names$"加入了群聊]]></template>'
        "<link_list>"
        '<link name="username" type="link_profile">'
        "<memberlist><member><username>wxid_a</username><nickname>Alice</nickname></member></memberlist>"
        "</link>"
        "</link_list>"
        "</content_template></sysmsgtemplate></sysmsg>"
    )
    # Missing required link -> must not substitute partial or guess from username.
    assert wechat_db._extract_wechat_xml(missing_member_xml, 10000) == (
        '[系统] "$username$"邀请"$names$"加入了群聊'
    )

    duplicate_link_xml = (
        '<sysmsg type="sysmsgtemplate"><sysmsgtemplate>'
        '<content_template type="tmpl_type_profile">'
        '<template><![CDATA["$username$"修改了群名]]></template>'
        "<link_list>"
        '<link name="username" type="link_profile">'
        "<memberlist><member><nickname>Alice</nickname></member></memberlist>"
        "</link>"
        '<link name="username" type="link_profile">'
        "<memberlist><member><nickname>Bob</nickname></member></memberlist>"
        "</link>"
        "</link_list>"
        "</content_template></sysmsgtemplate></sysmsg>"
    )
    assert wechat_db._extract_wechat_xml(duplicate_link_xml, 10000) == (
        '[系统] "$username$"修改了群名'
    )

    non_profile_link_xml = (
        '<sysmsg type="sysmsgtemplate"><sysmsgtemplate>'
        '<content_template type="tmpl_type_profile">'
        '<template><![CDATA[你撤回了一条消息 $revoke$]]></template>'
        "<link_list>"
        '<link name="revoke" type="link_revoke"><title>重新编辑</title></link>'
        "</link_list>"
        "</content_template></sysmsgtemplate></sysmsg>"
    )
    assert wechat_db._extract_wechat_xml(non_profile_link_xml, 10000) == (
        "[系统] 你撤回了一条消息 $revoke$"
    )

    blank_nickname_xml = _invite_template_xml(inviter="   ", members=("Bob",))
    assert wechat_db._extract_wechat_xml(blank_nickname_xml, 10000) == (
        '[系统] "$username$"邀请"$names$"加入了群聊'
    )


def test_sysmsgtemplate_ignores_unused_extra_links():
    xml = (
        '<sysmsg type="sysmsgtemplate"><sysmsgtemplate>'
        '<content_template type="tmpl_type_profile">'
        '<template><![CDATA["$username$"加入了群聊]]></template>'
        "<link_list>"
        '<link name="username" type="link_profile">'
        "<memberlist><member><nickname>Alice</nickname></member></memberlist>"
        "</link>"
        '<link name="unused" type="link_revoke"><title>忽略</title></link>'
        "</link_list>"
        "</content_template></sysmsgtemplate></sysmsg>"
    )
    assert wechat_db._extract_wechat_xml(xml, 10000) == '[系统] "Alice"加入了群聊'


def test_sysmsgtemplate_preserves_revokemsg_plain_text_and_length_bound():
    revoke_xml = (
        '<sysmsg type="revokemsg"><revokemsg>'
        "<content>Alice 撤回了一条消息</content>"
        "</revokemsg></sysmsg>"
    )
    assert wechat_db._extract_wechat_xml(revoke_xml, 10000) == "[系统] Alice 撤回了一条消息"
    assert wechat_db._extract_wechat_xml("Alice 邀请 Bob 加入了群聊", 10000) == (
        "Alice 邀请 Bob 加入了群聊"
    )

    long_name = "N" * 250
    long_xml = _invite_template_xml(inviter=long_name, members=("Bob",))
    result = wechat_db._extract_wechat_xml(long_xml, 10000)
    assert result.startswith('[系统] "NNN')
    assert len(result) == len("[系统] ") + 200


def test_sysmsgtemplate_ambiguous_nickname_keeps_original_template():
    xml = _invite_template_xml().replace(
        "</nickname>", "</nickname><nickname>Second choice</nickname>", 1,
    )
    assert wechat_db._extract_wechat_xml(xml, 10000) == (
        '[系统] "$username$"邀请"$names$"加入了群聊'
    )


@pytest.mark.parametrize("display, expected", [
    ("<template>$name$</template>", "[系统] $name$"),
    ("<plain>加入群聊</plain>", "[系统] 加入群聊"),
    ("", "[系统]"),
])
def test_sysmsgtemplate_never_uses_member_id_as_fallback(display, expected):
    xml = (
        '<sysmsg type="sysmsgtemplate"><sysmsgtemplate><content_template>'
        '<link_list><link name="name" type="link_profile">'
        "<memberlist><member><username>wxid_synthetic</username></member></memberlist>"
        "</link></link_list>"
        f"{display}</content_template></sysmsgtemplate></sysmsg>"
    )
    assert wechat_db._extract_wechat_xml(xml, 10000) == expected


def test_sysmsgtemplate_bounds_intermediate_expansions():
    xml = _invite_template_xml(
        members=("Alex", "Bo", "Casey"), separator="=" * 1200, template="$names$" * 20,
    )
    root = wechat_db._parse_xml_strict(xml)
    content = root.find("sysmsgtemplate/content_template")
    assert wechat_db._extract_sysmsg_template(content) == "Alex" + "=" * 196
