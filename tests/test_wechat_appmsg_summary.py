"""Synthetic regression tests for WeChat appmsg summary extraction (types 51, 57, 2001)."""
from __future__ import annotations

import sqlite3
from datetime import datetime

import pytest
import zstandard

from chatlog_keeper import wechat_db


_CONVERSATION = "synthetic-group@chatroom"
_SENDER = "wxid_synthetic_sender"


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
        shard_id="c" * 24,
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


@pytest.mark.parametrize(
    "xml, expected",
    [
        (
            "<msg><appmsg><type>51</type>"
            "<title>当前微信版本不支持展示该内容，请升级至最新版本。</title>"
            "<finderFeed><nickname>SyntheticAuthor</nickname>"
            "<desc>Synthetic clip description</desc></finderFeed>"
            "</appmsg></msg>",
            "[视频号 SyntheticAuthor: Synthetic clip description]",
        ),
        (
            "<msg><appmsg><type>51</type>"
            "<title>请升级微信版本查看</title>"
            "<finderFeed><desc>Description only</desc></finderFeed>"
            "</appmsg></msg>",
            "[视频号: Description only]",
        ),
        (
            "<msg><appmsg><type>51</type>"
            "<title>请升级微信版本查看</title>"
            "<finderFeed><nickname>AuthorOnly</nickname></finderFeed>"
            "</appmsg></msg>",
            "[视频号 AuthorOnly]",
        ),
        (
            "<msg><appmsg><type>51</type>"
            "<title>当前微信版本不支持展示该内容，请升级至最新版本。</title>"
            "</appmsg></msg>",
            "[视频号]",
        ),
    ],
)
def test_appmsg_type_51_extracts_finder_feed_instead_of_upgrade_title(xml, expected):
    assert wechat_db._extract_wechat_xml(xml, 49) == expected


def test_appmsg_type_35_keeps_existing_video_account_behavior():
    xml = "<msg><appmsg><type>35</type><title>Legacy Channel</title></appmsg></msg>"
    assert wechat_db._extract_wechat_xml(xml, 49) == "[视频号: Legacy Channel]"


def test_refermsg_falls_back_to_ref_msg_text_when_content_is_empty():
    xml = (
        "<msg><appmsg><type>57</type><title>收到，谢谢</title>"
        "<refermsg>"
        "<type>1</type>"
        "<svrid>9876543210</svrid>"
        "<displayname>SyntheticSpeaker</displayname>"
        "<content></content>"
        "<ref_msg_text>明天上午十点开会</ref_msg_text>"
        "<createtime>1700000000</createtime>"
        "</refermsg>"
        "</appmsg></msg>"
    )
    assert wechat_db._extract_wechat_xml(xml, 49) == (
        "[引用 SyntheticSpeaker: 明天上午十点开会] ↳svrid:543210 @2023-11-14 收到，谢谢"
    )


def test_refermsg_prefers_content_when_both_content_and_ref_msg_text_exist():
    xml = (
        "<msg><appmsg><type>57</type><title>好的</title>"
        "<refermsg>"
        "<type>1</type>"
        "<displayname>SyntheticSpeaker</displayname>"
        "<content>优先正文</content>"
        "<ref_msg_text>备用正文</ref_msg_text>"
        "</refermsg>"
        "</appmsg></msg>"
    )
    assert wechat_db._extract_wechat_xml(xml, 49) == "[引用 SyntheticSpeaker: 优先正文] 好的"


@pytest.mark.parametrize(
    "xml, expected",
    [
        (
            "<msg><appmsg><type>2001</type><title>微信红包</title>"
            "<wcpayinfo><receivertitle>恭喜发财，大吉大利</receivertitle></wcpayinfo>"
            "</appmsg></msg>",
            "[红包: 恭喜发财，大吉大利]",
        ),
        (
            "<msg><appmsg><type>2001</type><title>微信红包</title>"
            "<wcpayinfo><sendertitle>新年快乐</sendertitle></wcpayinfo>"
            "</appmsg></msg>",
            "[红包: 新年快乐]",
        ),
        (
            "<msg><appmsg><type>2001</type><title>微信红包</title>"
            "<wcpayinfo><receivertitle>微信红包</receivertitle>"
            "<sendertitle>万事如意</sendertitle></wcpayinfo>"
            "</appmsg></msg>",
            "[红包: 万事如意]",
        ),
        (
            "<msg><appmsg><type>2001</type><title>微信红包</title></appmsg></msg>",
            "[红包]",
        ),
        (
            "<msg><appmsg><type>2001</type><title>群收款</title>"
            "<wcpayinfo><newaa><billno>synthetic-bill</billno></newaa>"
            "<receivertitle>周五聚餐 AA</receivertitle></wcpayinfo>"
            "</appmsg></msg>",
            "[群收款: 周五聚餐 AA]",
        ),
        (
            "<msg><appmsg><type>2001</type><title>群收款</title>"
            "<wcpayinfo><newaa><billno>synthetic-bill</billno></newaa>"
            "<scenetext>露营车费</scenetext></wcpayinfo>"
            "</appmsg></msg>",
            "[群收款: 露营车费]",
        ),
        (
            "<msg><appmsg><type>2001</type><title>群收款</title>"
            "<wcpayinfo><newaa><billno>synthetic-bill</billno></newaa></wcpayinfo>"
            "</appmsg></msg>",
            "[群收款]",
        ),
    ],
)
def test_appmsg_type_2001_distinguishes_group_bill_and_keeps_redpacket_greeting(xml, expected):
    assert wechat_db._extract_wechat_xml(xml, 49) == expected


def test_payment_summary_ignores_unrelated_nested_metadata():
    xml = (
        "<msg><appmsg><type>2001</type><title>微信红包</title>"
        "<other><newaa/><receivertitle>Wrong card</receivertitle></other>"
        "<wcpayinfo><sendertitle>新年快乐</sendertitle></wcpayinfo></appmsg></msg>"
    )
    assert wechat_db._extract_wechat_xml(xml, 49) == "[红包: 新年快乐]"


def test_group_payment_summary_skips_generic_labels_and_bill_identifiers():
    xml = (
        "<msg><appmsg><type>2001</type><title>群收款</title>"
        "<wcpayinfo><newaa><billno>synthetic-id</billno><scenetext>聚会</scenetext></newaa>"
        "<receivertitle>微信红包</receivertitle></wcpayinfo></appmsg></msg>"
    )
    assert wechat_db._extract_wechat_xml(xml, 49) == "[群收款: 聚会]"


@pytest.mark.parametrize("reader", ["date", "since", "page"])
@pytest.mark.parametrize("compressed", [False, True])
def test_enriched_appmsgs_survive_every_reader_with_group_prefix(reader, compressed):
    cases = [
        (
            "synthetic-51",
            "<msg><appmsg><type>51</type><title>请升级微信版本查看</title>"
            "<finderFeed><nickname>AuthorX</nickname><desc>ClipY</desc></finderFeed>"
            "</appmsg></msg>",
            "[视频号 AuthorX: ClipY]",
        ),
        (
            "synthetic-57",
            "<msg><appmsg><type>57</type><title>回复内容</title>"
            "<refermsg><type>1</type><displayname>SpeakerA</displayname>"
            "<content /><ref_msg_text>被引用文本</ref_msg_text></refermsg>"
            "</appmsg></msg>",
            "[引用 SpeakerA: 被引用文本] 回复内容",
        ),
        (
            "synthetic-2001",
            "<msg><appmsg><type>2001</type><title>群收款</title>"
            "<wcpayinfo><newaa><billno>b1</billno></newaa>"
            "<sendertitle>团建分摊</sendertitle></wcpayinfo></appmsg></msg>",
            "[群收款: 团建分摊]",
        ),
    ]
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
        for offset, (svrid, xml, _) in enumerate(cases):
            payload = (_SENDER + ":\n" + xml).encode("utf-8")
            if compressed:
                payload = zstandard.ZstdCompressor().compress(payload)
            connection.execute(
                f'INSERT INTO "{table}" VALUES (?, ?, ?, ?, ?, NULL)',
                (49, 1700000000 + offset, 1, payload, svrid),
            )
        messages = _read(connection, reader)
        assert [msg.content for msg in messages] == [expected for _, _, expected in cases]
    finally:
        connection.close()
