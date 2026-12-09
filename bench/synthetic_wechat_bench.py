"""Synthetic WeChat 4.x decryption benchmark and dataset generator.

Generates realistic encrypted WeChat 4.x SQLCipher-4 stores modeled on the
observed schema, shard layout, B-tree indexes, zstd compression ratio,
heavy-tailed conversation distribution, ``contact.db`` structure, ``-wal`` /
``-shm`` sidecars, and optional Linux WCDB trailing zero-page preallocation.

No real WeChat data or keys are ever read or embedded; all records, identifiers,
and keys are synthetically generated from a deterministic seed.

Three tiered dataset profiles are provided:
  - ``small``  (~41 MB main + ~8.8 MB WAL):  2 message shards + contact.db
  - ``medium`` (~601 MB main + ~25.5 MB WAL): 6 message shards + contact.db
               (1:1 structural mirror of a real local WeChat 4.x store)
  - ``large``  (~1.92 GB main + ~48 MB WAL):  8 message shards + contact.db
               (heavy multi-year store with 16 MiB active WAL & zero prealloc)

Aliases ``export`` (same as ``medium``) and ``shard`` (single 212.25 MB shard)
are retained for compatibility.

Pipeline runs use a fresh process and a cold reader decrypt cache. The reader
authenticates every message shard and requests the first 500 rows of the first
synthetic group. Stage times are exclusive: KDF includes page-one key checks,
decrypt includes main-page authentication and output (plus startup and WAL
replay in independent shard workers), WAL includes in-process replay, and
query includes SQLite reads, zstd decoding and contact decoration. The JSON
report retains individual runs for comparisons with the same profile and seed.
Peak RSS (MiB) includes simultaneously sampled Linux workers; shared resident
pages count once per process and peaks shorter than a sample can be missed.

Examples::

    # Generate reusable datasets once
    python3 bench/synthetic_wechat_bench.py --phase generate --profile small  --fixture-dir bench/datasets/small
    python3 bench/synthetic_wechat_bench.py --phase generate --profile medium --fixture-dir bench/datasets/medium
    python3 bench/synthetic_wechat_bench.py --phase generate --profile large  --fixture-dir bench/datasets/large

    # Benchmark an existing generated dataset
    python3 bench/synthetic_wechat_bench.py --phase benchmark --fixture-dir bench/datasets/small --repeat 3

    # Compare cold Linux pipelines, with exclusive stage seconds and sampled tree RSS
    python3 bench/synthetic_wechat_bench.py --phase benchmark --fixture-dir bench/datasets/small --variants snapshot_only,decrypt_with_snapshot,end_to_end_reader --json-out small.json

    # One-shot ephemeral generate + benchmark
    python3 bench/synthetic_wechat_bench.py --profile small --repeat 2
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import multiprocessing
import os
import random
import sqlite3
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import ExitStack, contextmanager, nullcontext
from dataclasses import dataclass
from pathlib import Path
from typing import Optional
from unittest.mock import patch

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from chatlog_keeper import wechat_db
from chatlog_keeper.core import _snapshot, _wal

PAGE_SZ = 4096
RESERVE = 80
BODY_SZ = PAGE_SZ - RESERVE
KDF_ITER = 256000
WAL_MAGIC_LE = 0x377F0682
WAL_MAGIC_BE = 0x377F0683
WAL_VERSION = 3007000
SHM_SIZE = 32768
FOUR_MIB_WAL_MB = 4_194_304 / 1e6  # 4.194304 MB (1,018 frames, exact WCDB size)

VARIANTS = ("production", "hoisted", "batched", "parallel", "parallel-shards")
OPTIONAL_VARIANTS = ("rust",)
PIPELINE_MODES = ("snapshot_only", "decrypt_with_snapshot", "end_to_end_reader")


@dataclass(frozen=True)
class ShardSpec:
    name: str
    kind: str  # "message" | "contact"
    target_mb: float
    msg_tables: int = 48
    wal_mb: float = FOUR_MIB_WAL_MB
    wal_committed_frames: int = 0
    wal_shm_mode: str = "stale"  # "valid" | "stale" | "none"
    zero_tail_pages: int = 0

    @property
    def rel_path(self) -> Path:
        subdir = "contact" if self.kind == "contact" else "message"
        return Path("db_storage") / subdir / self.name


@dataclass(frozen=True)
class DatasetProfile:
    name: str
    description: str
    shards: tuple[ShardSpec, ...]
    contact_rows: int = 7665
    chatroom_rows: int = 128


PROFILES: dict[str, DatasetProfile] = {
    "small": DatasetProfile(
        name="small",
        description="Lightweight synthetic WeChat store (~41 MB, 2 msg shards + contact.db, active & stale WAL)",
        contact_rows=1200,
        chatroom_rows=24,
        shards=(
            ShardSpec("message_0.db", "message", 16.0, msg_tables=24, wal_mb=FOUR_MIB_WAL_MB, wal_committed_frames=24, wal_shm_mode="valid"),
            ShardSpec("message_1.db", "message", 24.0, msg_tables=24, wal_mb=FOUR_MIB_WAL_MB, wal_committed_frames=0, wal_shm_mode="stale"),
            ShardSpec("contact.db", "contact", 1.0, msg_tables=0, wal_mb=0.40, wal_committed_frames=8, wal_shm_mode="valid"),
        ),
    ),
    "medium": DatasetProfile(
        name="medium",
        description="1:1 structural mirror of real local WeChat store (~601 MB, 6 msg shards + contact.db + 25.5 MB WAL)",
        contact_rows=7665,
        chatroom_rows=128,
        shards=(
            ShardSpec("message_0.db", "message", 24.55, msg_tables=48, wal_mb=FOUR_MIB_WAL_MB, wal_committed_frames=32, wal_shm_mode="valid"),
            ShardSpec("message_1.db", "message", 183.09, msg_tables=48, wal_mb=FOUR_MIB_WAL_MB, wal_committed_frames=0, wal_shm_mode="stale"),
            ShardSpec("message_2.db", "message", 212.25, msg_tables=48, wal_mb=FOUR_MIB_WAL_MB, wal_committed_frames=0, wal_shm_mode="stale"),
            ShardSpec("message_3.db", "message", 140.96, msg_tables=48, wal_mb=0.383192, wal_committed_frames=0, wal_shm_mode="stale"),
            ShardSpec("message_4.db", "message", 18.48, msg_tables=48, wal_mb=FOUR_MIB_WAL_MB, wal_committed_frames=16, wal_shm_mode="stale"),
            ShardSpec("message_5.db", "message", 15.86, msg_tables=48, wal_mb=FOUR_MIB_WAL_MB, wal_committed_frames=0, wal_shm_mode="stale"),
            ShardSpec("contact.db", "contact", 5.73, msg_tables=0, wal_mb=FOUR_MIB_WAL_MB, wal_committed_frames=0, wal_shm_mode="valid"),
        ),
    ),
    "large": DatasetProfile(
        name="large",
        description="Heavy multi-year WeChat store (~1.92 GB, 8 msg shards + contact.db, 16 MiB active WAL & zero prealloc)",
        contact_rows=15000,
        chatroom_rows=256,
        shards=(
            ShardSpec("message_0.db", "message", 48.0, msg_tables=64, wal_mb=16.0, wal_committed_frames=256, wal_shm_mode="valid"),
            ShardSpec("message_1.db", "message", 256.0, msg_tables=64, wal_mb=FOUR_MIB_WAL_MB, wal_committed_frames=0, wal_shm_mode="stale"),
            ShardSpec("message_2.db", "message", 320.0, msg_tables=64, wal_mb=FOUR_MIB_WAL_MB, wal_committed_frames=0, wal_shm_mode="stale", zero_tail_pages=256),
            ShardSpec("message_3.db", "message", 384.0, msg_tables=64, wal_mb=FOUR_MIB_WAL_MB, wal_committed_frames=64, wal_shm_mode="stale"),
            ShardSpec("message_4.db", "message", 320.0, msg_tables=64, wal_mb=FOUR_MIB_WAL_MB, wal_committed_frames=0, wal_shm_mode="stale"),
            ShardSpec("message_5.db", "message", 256.0, msg_tables=64, wal_mb=FOUR_MIB_WAL_MB, wal_committed_frames=0, wal_shm_mode="stale", zero_tail_pages=128),
            ShardSpec("message_6.db", "message", 192.0, msg_tables=64, wal_mb=FOUR_MIB_WAL_MB, wal_committed_frames=0, wal_shm_mode="stale"),
            ShardSpec("message_7.db", "message", 128.0, msg_tables=64, wal_mb=FOUR_MIB_WAL_MB, wal_committed_frames=32, wal_shm_mode="valid"),
            ShardSpec("contact.db", "contact", 12.0, msg_tables=0, wal_mb=FOUR_MIB_WAL_MB, wal_committed_frames=16, wal_shm_mode="valid"),
        ),
    ),
    "shard": DatasetProfile(
        name="shard",
        description="Single large message shard (~212 MB) matching message_2.db",
        contact_rows=0,
        chatroom_rows=0,
        shards=(
            ShardSpec("message_0.db", "message", 212.25, msg_tables=48, wal_mb=FOUR_MIB_WAL_MB, wal_committed_frames=0, wal_shm_mode="stale"),
        ),
    ),
}
PROFILES["export"] = PROFILES["medium"]


def vm_hwm_mb() -> float:
    """Peak RSS of this mm; unlike ru_maxrss it is not inherited across exec."""
    try:
        with open("/proc/self/status", encoding="utf-8") as status:
            for line in status:
                if line.startswith("VmHWM:"):
                    return int(line.split()[1]) / 1024.0
    except OSError:
        pass
    return 0.0


def _aes():
    try:
        from Crypto.Cipher import AES
    except ImportError:
        from Cryptodome.Cipher import AES
    return AES


def _zstd_compress_fn():
    """Return a callable bytes->bytes zstd compressor, or None if unavailable."""
    try:
        import zstandard as zstd

        compressor = zstd.ZstdCompressor(level=3)
        return compressor.compress
    except ImportError:
        pass
    try:
        from compression import zstd as std_zstd  # Python 3.14+

        return lambda data: std_zstd.compress(data, level=3)
    except ImportError:
        return None


# ─── Realistic synthetic content generators ──────────────────────────────────

_TEXT_SNIPPETS = (
    "好的，下午三点会议室见，我提前十分钟把资料发群里。",
    "收到，已经同步更新到文档第 4 节了，麻烦有空复核一下。",
    "刚刚测试通过，延迟从 420ms 降到了 95ms，峰值内存没涨。",
    "周末要不要去西湖边走走？天气预报说周六晴，温度 22 度。",
    "这个版本先把 WAL 校验和解密解耦，后面再看分片并发。",
    "Lunch at 12:15? I'll bring the benchmark notes from yesterday.",
    "嗯嗯，没问题，晚点我把整理好的截图和日志一起打包发你。",
    "对了，记得把本地缓存清理一下，旧的索引可能还留在目录里。",
    "刚看了一眼监控面板，吞吐已经稳定在 180 MB/s 左右了。",
    "行，那就按方案 B 推进，明天上午十点前给一版可运行的结果。",
)

_LONG_TEXT = (
    "【同步纪要】本次迭代主要完成了三项内容："
    "1. 梳理本地加密存储结构与分片分布，确认主库页大小 4096B、保留区 80B、"
    "主密钥采用 256000 轮 PBKDF2-HMAC-SHA512 派生每库独立页密钥；"
    "2. 补齐 WAL 帧校验与过期 SHM 索引回退场景，避免只测无 WAL 理想路径；"
    "3. 构造大中小三档合成数据集用于本地回归与性能基线对比。"
)


def _build_payload_pool(rng: random.Random, senders: list[str]) -> list[tuple[int, object, Optional[int], bytes]]:
    """Pre-build a realistic pool of (local_type, content, wcdb_ct, packed_info).

    Proportions mirror observed real WeChat 4.x message_5.db statistics:
      - ~72% type=1 text (short, medium, occasional long, ~35% group-prefixed)
      - ~12% type=47 emoji XML
      - ~7.5% type=3 image XML
      - ~5.0% composite appmsg types (refermsg/file/link/merged-forward)
      - ~2.3% type=10000 system notice
      - ~1.2% type=43 video / type=34 voice XML
      - ~28% zstd-compressed (WCDB_CT_message_content=4)
    """
    compress = _zstd_compress_fn()
    pool: list[tuple[int, object, Optional[int], bytes]] = []
    packed_samples = [
        bytes((0x08, i % 4, 0x10, (i * 7) & 0x7F, 0x18, (i * 13) & 0x7F, 0x20))
        for i in range(64)
    ]

    for idx in range(500):
        r = rng.random()
        sender = senders[idx % len(senders)]
        is_group_prefixed = rng.random() < 0.35
        prefix = f"{sender}:\n" if is_group_prefixed else ""
        packed = packed_samples[idx % len(packed_samples)]

        if r < 0.72:
            local_type = 1
            sub = rng.random()
            if sub < 0.65:
                text = prefix + _TEXT_SNIPPETS[idx % len(_TEXT_SNIPPETS)]
            elif sub < 0.94:
                a = _TEXT_SNIPPETS[idx % len(_TEXT_SNIPPETS)]
                b = _TEXT_SNIPPETS[(idx + 3) % len(_TEXT_SNIPPETS)]
                text = f"{prefix}{a}\n{b} #{idx:04d}"
            else:
                repeat = rng.randint(4, 14)
                text = prefix + ("\n".join(f"[{j}] {_LONG_TEXT}" for j in range(repeat)))
        elif r < 0.84:
            local_type = 47
            md5_hex = hashlib.md5(f"emoji-{idx}".encode()).hexdigest()
            text = (
                f'{prefix}<msg><emoji fromusername="{sender}" tousername="wxid_synth_self" '
                f'type="2" idbuffer="media:0_0" md5="{md5_hex}" len="{18000 + idx * 17}" '
                f'productid="com.synthetic.sticker.{idx % 9}" '
                f'cdnurl="https://synthetic.local/emoji/{md5_hex}" '
                f'thumburl="https://synthetic.local/thumb/{md5_hex}" '
                f'width="240" height="240" /></msg>'
            )
        elif r < 0.915:
            local_type = 3
            aeskey = hashlib.sha256(f"img-{idx}".encode()).hexdigest()[:32]
            md5_hex = hashlib.md5(f"img-{idx}".encode()).hexdigest()
            text = (
                f'{prefix}<msg><img aeskey="{aeskey}" encryver="1" '
                f'cdnthumbaeskey="{aeskey}" cdnthumburl="3057020100044b30490201000204{md5_hex}" '
                f'cdnthumblength="{4200 + idx * 13}" cdnthumbheight="120" cdnthumbwidth="120" '
                f'cdnmidheight="1080" cdnmidwidth="1440" cdnhdheight="0" cdnhdwidth="0" '
                f'cdnmidimgurl="3057020100044b30490201000204{md5_hex}" '
                f'length="{120000 + idx * 511}" md5="{md5_hex}" /></msg>'
            )
        elif r < 0.965:
            sub_kind = idx % 4
            if sub_kind == 0:
                local_type = (57 << 32) | 49  # 244813135921 refermsg
                quote = _TEXT_SNIPPETS[(idx + 1) % len(_TEXT_SNIPPETS)]
                reply = _TEXT_SNIPPETS[(idx + 2) % len(_TEXT_SNIPPETS)]
                text = (
                    f"{prefix}<msg><appmsg appid=\"\" sdkver=\"0\"><title>{reply}</title>"
                    f"<type>57</type><refermsg><type>1</type><svrid>{90000000000 + idx}</svrid>"
                    f"<fromusr>{sender}</fromusr><chatusr>{sender}</chatusr>"
                    f"<displayname>合成成员{idx % 40}</displayname>"
                    f"<content>{quote}</content></refermsg></appmsg></msg>"
                )
            elif sub_kind == 1:
                local_type = (6 << 32) | 49  # file
                text = (
                    f"{prefix}<msg><appmsg appid=\"\" sdkver=\"0\">"
                    f"<title>synthetic-report-{idx:04d}.pdf</title><type>6</type>"
                    f"<appattach><totallen>{245760 + idx * 1024}</totallen><fileext>pdf</fileext>"
                    f"<cdnattachurl>3057020100044b30490201{idx:012x}</cdnattachurl></appattach>"
                    f"</appmsg></msg>"
                )
            elif sub_kind == 2:
                local_type = (5 << 32) | 49  # web link card
                text = (
                    f"{prefix}<msg><appmsg appid=\"\" sdkver=\"0\">"
                    f"<title>合成技术文章：SQLCipher 4 页加密与 WAL 恢复说明 #{idx}</title>"
                    f"<des>本地合成基准测试链接卡片，用于模拟公众号与网页转发消息负载。</des>"
                    f"<type>5</type><url>https://synthetic.local/articles/{idx}</url>"
                    f"</appmsg></msg>"
                )
            else:
                local_type = (19 << 32) | 49  # merged forward
                items = "".join(
                    f"<dataitem datatype=\"1\"><sourcename>成员{k}</sourcename>"
                    f"<datadesc>{_TEXT_SNIPPETS[(idx + k) % len(_TEXT_SNIPPETS)]}</datadesc></dataitem>"
                    for k in range(5)
                )
                text = (
                    f"{prefix}<msg><appmsg><title>群聊的聊天记录</title><type>19</type>"
                    f"<recorditem><![CDATA[<recordinfo><datalist count=\"5\">{items}"
                    f"</datalist></recordinfo>]]></recorditem></appmsg></msg>"
                )
        elif r < 0.988:
            local_type = 10000
            text = f"\"合成成员{idx % 30}\" 邀请 \"合成成员{(idx + 5) % 30}\" 加入了群聊"
        else:
            if idx % 2 == 0:
                local_type = 43
                md5_hex = hashlib.md5(f"vid-{idx}".encode()).hexdigest()
                text = (
                    f'{prefix}<msg><videomsg aeskey="{md5_hex}" cdnvideourl="305702{md5_hex}" '
                    f'length="{1800000 + idx * 1024}" playlength="{5 + (idx % 45)}" '
                    f'cdnthumblength="6200" cdnthumbwidth="360" cdnthumbheight="640" '
                    f'md5="{md5_hex}" /></msg>'
                )
            else:
                local_type = 34
                text = (
                    f'{prefix}<msg><voicemsg endflag="1" length="{8000 + idx * 32}" '
                    f'voicelength="{1500 + (idx % 12) * 1000}" clientmsgid="synth_{idx}" '
                    f'fromusername="{sender}" voiceformat="4" /></msg>'
                )

        # Match observed ~27.8% WCDB zstd compression (predominantly XML & longer text)
        raw_bytes = text.encode("utf-8")
        should_compress = compress is not None and (
            (local_type != 1 and len(raw_bytes) >= 120 and rng.random() < 0.85)
            or (local_type == 1 and len(raw_bytes) >= 160 and rng.random() < 0.30)
        )
        if should_compress:
            pool.append((local_type, compress(raw_bytes), 4, packed))
        else:
            pool.append((local_type, text, None, packed))

    return pool


def _heavy_tail_weights(count: int) -> list[float]:
    """Zipf-like weights mirroring observed per-table row skew (min=1..max=20k+)."""
    raw = [1.0 / ((rank + 1) ** 1.35) for rank in range(count)]
    total = sum(raw)
    return [w / total for w in raw]


def _init_reserved_sqlite(path: Path, reserve: int = RESERVE) -> None:
    """Create an empty 1-page SQLite DB with ``reserve`` bytes per page.

    SQLCipher-4 stores ``[IV(16) + HMAC-SHA512(64)]`` in the last 80 bytes of
    every 4096-byte page.  Setting header byte 20 = 80 and the initial B-tree
    cell-content offset to ``4096 - 80 = 4016`` ensures SQLite never places
    payload bytes in the reserved trailer, so decrypted databases pass
    ``PRAGMA integrity_check`` and work end-to-end with ``WeChatDBReader``.
    """
    page = bytearray(PAGE_SZ)
    page[0:16] = b"SQLite format 3\x00"
    struct.pack_into(">H", page, 16, PAGE_SZ)
    page[18:24] = bytes((1, 1, reserve, 64, 32, 32))
    struct.pack_into(">II", page, 24, 1, 1)  # change_counter=1, db_pages=1
    struct.pack_into(">I", page, 44, 4)      # schema format 4
    struct.pack_into(">I", page, 56, 1)      # UTF-8 encoding
    struct.pack_into(">II", page, 92, 1, 3045000)
    page[100] = 0x0D                         # leaf table b-tree page
    struct.pack_into(">H", page, 105, PAGE_SZ - reserve)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(page)


def _create_msg_table(connection: sqlite3.Connection, table: str) -> None:
    connection.execute(
        f'CREATE TABLE "{table}"('
        "local_id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "server_id INTEGER, local_type INTEGER, sort_seq INTEGER, "
        "real_sender_id INTEGER, create_time INTEGER, status INTEGER, "
        "upload_status INTEGER, download_status INTEGER, server_seq INTEGER, "
        "origin_source INTEGER, source TEXT, message_content TEXT, "
        "compress_content TEXT, packed_info_data BLOB, "
        "WCDB_CT_message_content INTEGER DEFAULT NULL, "
        "WCDB_CT_source INTEGER DEFAULT NULL)"
    )


def _create_msg_indexes(connection: sqlite3.Connection, table: str) -> None:
    connection.execute(f'CREATE INDEX "{table}_SENDERID" ON "{table}"(real_sender_id)')
    connection.execute(f'CREATE INDEX "{table}_SERVERID" ON "{table}"(server_id)')
    connection.execute(f'CREATE INDEX "{table}_SORTSEQ" ON "{table}"(sort_seq)')
    connection.execute(f'CREATE INDEX "{table}_TYPE_SEQ" ON "{table}"(local_type, sort_seq)')


def build_plaintext_message_db(
    path: Path,
    target_bytes: int,
    *,
    num_tables: int,
    shard_index: int,
    seed: int,
) -> dict:
    """Build a realistic plaintext WeChat 4.x message_N.db SQLite database."""
    rng = random.Random(seed + shard_index * 1009)
    num_tables = max(1, num_tables)
    num_senders = max(32, min(450, num_tables * 7))

    # Build Name2Id participants: top ~20% of tables are group chats
    num_groups = max(1, num_tables // 5)
    conversations: list[str] = []
    for i in range(num_groups):
        conversations.append(f"{50000000 + shard_index * 1000 + i}@chatroom")
    for i in range(num_tables - num_groups):
        conversations.append(f"wxid_synth_{shard_index:02d}_{i:04d}")

    senders = [f"wxid_synth_user_{i:04d}" for i in range(num_senders)]
    name2id_entries = list(dict.fromkeys(conversations + senders))
    pool = _build_payload_pool(rng, senders)

    _init_reserved_sqlite(path, RESERVE)
    connection = sqlite3.connect(path)
    try:
        connection.execute("PRAGMA journal_mode = MEMORY")
        connection.execute("PRAGMA synchronous = OFF")
        connection.execute("PRAGMA temp_store = MEMORY")
        connection.execute("PRAGMA cache_size = -65536")

        connection.execute("CREATE TABLE TimeStamp(timestamp INTEGER)")
        connection.execute("INSERT INTO TimeStamp(timestamp) VALUES (?)", (1_765_200_000,))
        connection.execute(
            "CREATE TABLE wcdb_builtin_compression_record("
            "tableName TEXT PRIMARY KEY, columns TEXT NOT NULL, rowid INTEGER"
            ") WITHOUT ROWID"
        )
        connection.execute(
            "CREATE TABLE Name2Id(user_name TEXT PRIMARY KEY, is_session INTEGER)"
        )
        conv_set = set(conversations)
        connection.executemany(
            "INSERT INTO Name2Id(user_name, is_session) VALUES (?, ?)",
            [(name, 1 if name in conv_set else 0) for name in name2id_entries],
        )

        tables = [
            "Msg_" + hashlib.md5(conv.encode("utf-8")).hexdigest()
            for conv in conversations
        ]
        for table in tables:
            _create_msg_table(connection, table)
        connection.commit()

        # Estimate rows needed before creating 4 B-tree indexes (~1.40x expansion).
        pre_index_target = int(target_bytes * 0.70)
        weights = _heavy_tail_weights(len(tables))
        base_ts = 1_733_664_000  # 1 year before 2025-12
        span_ts = 31_536_000
        server_id = 10_000_000_000 + shard_index * 100_000_000
        total_rows = 0
        zstd_rows = 0
        table_row_counts = [0] * len(tables)

        def insert_rows(table_idx: int, count: int) -> None:
            nonlocal server_id, total_rows, zstd_rows
            if count <= 0:
                return
            table = tables[table_idx]
            pool_len = len(pool)
            n_names = len(name2id_entries)
            user_start = num_groups + 1
            user_span = max(1, n_names - num_groups)
            start_seq = table_row_counts[table_idx]
            rows = []
            # Spread timestamps across the full 1-year window
            for step in range(count):
                seq = start_seq + step + 1
                server_id += 1
                create_time = base_ts + ((seq * 1831 + table_idx * 4099) % span_ts)
                sort_seq = create_time * 1000 + (seq % 1000)
                sender_rowid = user_start + ((seq + table_idx * 17) % user_span)
                local_type, content, wcdb_ct, packed = pool[(seq * 13 + table_idx * 7) % pool_len]
                if wcdb_ct == 4:
                    zstd_rows += 1
                rows.append(
                    (
                        server_id,
                        local_type,
                        sort_seq,
                        sender_rowid,
                        create_time,
                        2,
                        0,
                        0,
                        seq,
                        0,
                        "",
                        content,
                        None,
                        packed,
                        wcdb_ct,
                        None,
                    )
                )
            connection.executemany(
                f'INSERT INTO "{table}"('
                "server_id, local_type, sort_seq, real_sender_id, create_time, "
                "status, upload_status, download_status, server_seq, origin_source, "
                "source, message_content, compress_content, packed_info_data, "
                "WCDB_CT_message_content, WCDB_CT_source"
                ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                rows,
            )
            table_row_counts[table_idx] += count
            total_rows += count

        # Seed every table with at least a small tail so all tables are populated
        for idx in range(len(tables)):
            min_rows = max(2, int(25 * weights[idx] * len(tables)))
            insert_rows(idx, min_rows)
        connection.commit()

        # Grow in rounds following the heavy-tail distribution until pre_index_target
        est_bytes_per_row = 310
        while path.stat().st_size < pre_index_target:
            remaining_bytes = max(est_bytes_per_row * 500, pre_index_target - path.stat().st_size)
            batch_total = max(2000, min(60000, int(remaining_bytes / est_bytes_per_row)))
            for idx, weight in enumerate(weights):
                n = int(round(batch_total * weight))
                if n > 0:
                    insert_rows(idx, n)
            connection.commit()
            if total_rows > 0:
                est_bytes_per_row = max(120, path.stat().st_size / total_rows)

        # Create the 4 standard WCDB indexes per Msg_* table
        for table in tables:
            _create_msg_indexes(connection, table)
        connection.commit()

        # Fine top-up after indexing so final file size closely matches target_bytes
        while path.stat().st_size < int(target_bytes * 0.985):
            remaining_bytes = target_bytes - path.stat().st_size
            post_bytes_per_row = max(160, path.stat().st_size / max(1, total_rows))
            add_total = max(500, min(20000, int(remaining_bytes / post_bytes_per_row)))
            top_k = min(6, len(tables))
            top_w = sum(weights[:top_k])
            for idx in range(top_k):
                n = max(1, int(round(add_total * (weights[idx] / top_w))))
                insert_rows(idx, n)
            connection.commit()

        # Leave DB in clean checkpointed WAL header state (write/read ver = 2)
        # matching real WeChat 4.x DBs so subsequent WAL commits only touch -wal.
        connection.execute("PRAGMA journal_mode = WAL")
        connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        connection.commit()
        return {
            "tables": len(tables),
            "indexes": len(tables) * 4,
            "rows": total_rows,
            "zstd_rows": zstd_rows,
            "top_table": tables[0],
            "name2id_rows": len(name2id_entries),
        }
    finally:
        connection.close()


def build_plaintext_contact_db(
    path: Path,
    target_bytes: int,
    *,
    contact_rows: int,
    chatroom_rows: int,
    seed: int,
) -> dict:
    """Build a realistic plaintext WeChat 4.x contact.db SQLite database."""
    rng = random.Random(seed + 99991)
    contact_rows = max(50, contact_rows)
    chatroom_rows = max(4, chatroom_rows)
    _init_reserved_sqlite(path, RESERVE)
    connection = sqlite3.connect(path)
    try:
        connection.execute("PRAGMA journal_mode = MEMORY")
        connection.execute("PRAGMA synchronous = OFF")
        connection.execute("PRAGMA temp_store = MEMORY")
        connection.execute("PRAGMA cache_size = -32768")

        contact_ddl = (
            "(id INTEGER PRIMARY KEY, username TEXT, local_type INTEGER, alias TEXT, "
            "encrypt_username TEXT, flag INTEGER, delete_flag INTEGER, verify_flag INTEGER, "
            "remark TEXT, remark_quan_pin TEXT, remark_pin_yin_initial TEXT, nick_name TEXT, "
            "pin_yin_initial TEXT, quan_pin TEXT, big_head_url TEXT, small_head_url TEXT, "
            "head_img_md5 TEXT, chat_room_notify INTEGER, is_in_chat_room INTEGER, "
            "description TEXT, extra_buffer BLOB, chat_room_type INTEGER)"
        )
        connection.execute(f"CREATE TABLE contact{contact_ddl}")
        connection.execute(f"CREATE TABLE stranger{contact_ddl}")
        connection.execute(
            "CREATE TABLE name2id(id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE)"
        )
        connection.execute(
            "CREATE TABLE chat_room(id INTEGER PRIMARY KEY, username TEXT, owner TEXT, ext_buffer BLOB)"
        )
        connection.execute(
            "CREATE TABLE chat_room_info_detail("
            "room_id INTEGER PRIMARY KEY, username TEXT, announcement TEXT, announcement_editor TEXT)"
        )
        connection.execute(
            "CREATE TABLE chatroom_member("
            "room_id INTEGER, member_id INTEGER, display_name TEXT)"
        )
        connection.execute(
            "CREATE TABLE biz_info(id INTEGER PRIMARY KEY, username TEXT, brand_list TEXT)"
        )

        extra_blob = bytes(rng.getrandbits(8) for _ in range(96))
        contacts_batch = []
        name2id_batch = []
        for idx in range(1, contact_rows + 1):
            is_group = idx <= chatroom_rows
            if is_group:
                username = f"{50000000 + idx - 1}@chatroom"
                local_type = 2
                nick = f"合成群聊-{idx:03d}"
                remark = f"项目组-{idx:03d}" if idx % 3 == 0 else ""
            else:
                username = f"wxid_synth_user_{idx:05d}"
                local_type = 1
                nick = f"合成联系人{idx:05d}"
                remark = f"备注{idx:04d}" if idx % 2 == 0 else ""
            md5_hex = hashlib.md5(username.encode()).hexdigest()
            head = f"https://synthetic.local/avatar/{md5_hex}/132"
            contacts_batch.append(
                (
                    idx,
                    username,
                    local_type,
                    f"alias_{idx:05d}" if idx % 5 == 0 else "",
                    f"v3_{md5_hex}@stranger",
                    1,
                    0,
                    0,
                    remark,
                    f"beizhu{idx}" if remark else "",
                    f"BZ{idx}" if remark else "",
                    nick,
                    f"HC{idx}",
                    f"hecheng{idx}",
                    head,
                    head,
                    md5_hex,
                    1,
                    1 if is_group else 0,
                    f"synthetic contact profile {idx}",
                    extra_blob,
                    0,
                )
            )
            name2id_batch.append((username,))

        connection.executemany(
            "INSERT INTO contact VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            contacts_batch,
        )
        connection.executemany("INSERT INTO name2id(username) VALUES (?)", name2id_batch)

        room_rows = []
        detail_rows = []
        member_rows = []
        for room_idx in range(1, chatroom_rows + 1):
            room_name = f"{50000000 + room_idx - 1}@chatroom"
            owner = f"wxid_synth_user_{chatroom_rows + (room_idx % 50) + 1:05d}"
            room_rows.append((room_idx, room_name, owner, extra_blob * 2))
            detail_rows.append(
                (room_idx, room_name, f"合成群公告 #{room_idx}: 仅用于本地性能评估。", owner)
            )
            members_per_room = max(10, min(120, contact_rows // max(1, chatroom_rows)))
            for m in range(members_per_room):
                member_id = chatroom_rows + 1 + ((room_idx * 31 + m) % max(1, contact_rows - chatroom_rows))
                member_rows.append((room_idx, member_id, f"群成员{m:03d}"))

        connection.executemany("INSERT INTO chat_room VALUES (?,?,?,?)", room_rows)
        connection.executemany("INSERT INTO chat_room_info_detail VALUES (?,?,?,?)", detail_rows)
        connection.executemany("INSERT INTO chatroom_member VALUES (?,?,?)", member_rows)
        connection.execute("CREATE INDEX idx_contact_username ON contact(username)")
        connection.execute("CREATE INDEX idx_member_room ON chatroom_member(room_id)")
        connection.commit()

        # Pad extra_buffer rows in chatroom_member / biz_info if target_bytes is larger
        extra_idx = 0
        pad_blob = "P" * 512
        while path.stat().st_size < int(target_bytes * 0.96):
            extra_rows = [
                (extra_idx + k + 1, f"gh_synth_{extra_idx + k:06d}", pad_blob)
                for k in range(500)
            ]
            extra_idx += 500
            connection.executemany("INSERT INTO biz_info VALUES (?,?,?)", extra_rows)
            connection.commit()

        connection.execute("PRAGMA journal_mode = WAL")
        connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        connection.commit()
        return {
            "tables": 7,
            "indexes": 2,
            "rows": contact_rows + len(member_rows) + extra_idx,
            "contact_rows": contact_rows,
            "chatroom_rows": chatroom_rows,
            "top_table": "contact",
        }
    finally:
        connection.close()


# ─── SQLCipher-4 page + WAL/SHM encryption ───────────────────────────────────

def _encrypt_page(
    plain_page: bytes,
    page_key: bytes,
    mac_key: bytes,
    salt: bytes,
    page_no: int,
    AES,
    rng_iv: bytes,
) -> bytes:
    prefix = 16 if page_no == 1 else 0
    body = plain_page[prefix : PAGE_SZ - RESERVE]
    ciphertext = AES.new(page_key, AES.MODE_CBC, rng_iv).encrypt(body)
    mac = hmac.digest(
        mac_key,
        ciphertext + rng_iv + struct.pack("<I", page_no),
        "sha512",
    )
    return (salt if page_no == 1 else b"") + ciphertext + rng_iv + mac


def encrypt_db(
    plain_path: Path,
    enc_path: Path,
    enc_key: bytes,
    salt: bytes,
    *,
    zero_tail_pages: int = 0,
) -> tuple[int, bytes, bytes]:
    """Encrypt a plaintext SQLite file into the WeChat SQLCipher-4 page layout.

    Returns ``(logical_pages, page_key, mac_key)``.
    """
    AES = _aes()
    page_key = hashlib.pbkdf2_hmac("sha512", enc_key, salt, KDF_ITER, dklen=32)
    mac_key = hashlib.pbkdf2_hmac(
        "sha512", page_key, bytes(b ^ 0x3A for b in salt), 2, dklen=32
    )
    pages = 0
    enc_path.parent.mkdir(parents=True, exist_ok=True)
    with open(plain_path, "rb") as src, open(enc_path, "wb") as dst:
        pending = bytearray()
        while True:
            page = src.read(PAGE_SZ)
            if len(page) < PAGE_SZ:
                break
            pages += 1
            iv = os.urandom(16)
            pending += _encrypt_page(page, page_key, mac_key, salt, pages, AES, iv)
            if len(pending) >= PAGE_SZ * 256:
                dst.write(pending)
                pending.clear()
        if pending:
            dst.write(pending)
        if zero_tail_pages > 0:
            zero_chunk = b"\x00" * (PAGE_SZ * min(256, zero_tail_pages))
            remaining = zero_tail_pages
            while remaining > 0:
                take = min(256, remaining)
                dst.write(zero_chunk[: take * PAGE_SZ])
                remaining -= take
    return pages, page_key, mac_key


def _build_shm_bytes(
    *,
    mx_frame: int,
    n_page: int,
    frame_checksum: tuple[int, int],
    salt1: int,
    salt2: int,
    big_endian_checksum: bool = False,
    stale: bool = False,
) -> bytes:
    """Build a 32 KiB SQLite WAL-index (-shm) file."""
    native = "<" if sys.byteorder == "little" else ">"
    header = bytearray(48)
    struct.pack_into(f"{native}I", header, 0, WAL_VERSION)
    header[12] = 1  # isInit
    header[13] = 1 if big_endian_checksum else 0
    struct.pack_into(f"{native}H", header, 14, PAGE_SZ)
    struct.pack_into(f"{native}II", header, 16, mx_frame, n_page)
    struct.pack_into(f"{native}II", header, 24, *frame_checksum)
    effective_salt1 = (salt1 ^ 0x11111111) if stale else salt1
    header[32:40] = struct.pack(">II", effective_salt1, salt2)
    checksum = _wal._checksum_bytes(
        bytes(header[:40]),
        big_endian=(sys.byteorder == "big"),
    )
    struct.pack_into(f"{native}II", header, 40, *checksum)
    raw = bytearray(SHM_SIZE)
    raw[:48] = header
    raw[48:96] = header
    return bytes(raw)


def _generate_wal_and_shm(
    plain_path: Path,
    enc_path: Path,
    *,
    spec: ShardSpec,
    logical_pages: int,
    page_key: bytes,
    mac_key: bytes,
    salt: bytes,
    top_table: str,
    seed: int,
) -> dict:
    """Create realistic encrypted ``-wal`` and ``-shm`` sidecars beside ``enc_path``."""
    wal_path = enc_path.with_name(enc_path.name + "-wal")
    shm_path = enc_path.with_name(enc_path.name + "-shm")
    wal_path.unlink(missing_ok=True)
    shm_path.unlink(missing_ok=True)

    target_wal_bytes = int(round(spec.wal_mb * 1e6))
    frame_size = 24 + PAGE_SZ
    target_phys_frames = max(0, (target_wal_bytes - 32) // frame_size) if target_wal_bytes >= 32 else 0
    if spec.wal_committed_frames <= 0 and target_phys_frames <= 0:
        return {"wal_bytes": 0, "wal_physical_frames": 0, "wal_committed_frames": 0, "shm_mode": "none"}

    AES = _aes()
    rng = random.Random(seed + hash(spec.name) % 100003)

    if spec.wal_committed_frames > 0:
        # Produce real SQLite WAL frames against plain_path, then encrypt every
        # frame page and recompute SQLite's cumulative WAL checksums.
        conn = sqlite3.connect(plain_path)
        plain_wal_bytes = b""
        try:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA wal_autocheckpoint = 0")
            conn.execute("PRAGMA synchronous = OFF")
            plain_wal_path = plain_path.with_name(plain_path.name + "-wal")
            commit_round = 0
            while True:
                commit_round += 1
                if spec.kind == "contact":
                    rows = [
                        (
                            9_000_000 + commit_round * 100 + k,
                            f"gh_wal_{commit_round:04d}_{k:03d}",
                            "W" * 512,
                        )
                        for k in range(20)
                    ]
                    conn.executemany("INSERT INTO biz_info VALUES (?,?,?)", rows)
                else:
                    base_ts = 1_765_200_100 + commit_round * 60
                    rows = [
                        (
                            90_000_000_000 + commit_round * 1000 + k,
                            1,
                            (base_ts + k) * 1000,
                            max(2, (spec.msg_tables // 5) + 1 + (k % 10)),
                            base_ts + k,
                            2,
                            0,
                            0,
                            900000 + commit_round * 100 + k,
                            0,
                            "",
                            f"[WAL commit #{commit_round}-{k}] {_LONG_TEXT}",
                            None,
                            b"\x08\x01\x10\x02\x18\x03\x20",
                            None,
                            None,
                        )
                        for k in range(18)
                    ]
                    conn.executemany(
                        f'INSERT INTO "{top_table}"('
                        "server_id, local_type, sort_seq, real_sender_id, create_time, "
                        "status, upload_status, download_status, server_seq, origin_source, "
                        "source, message_content, compress_content, packed_info_data, "
                        "WCDB_CT_message_content, WCDB_CT_source"
                        ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        rows,
                    )
                conn.commit()
                if plain_wal_path.exists():
                    cur_frames = max(0, (plain_wal_path.stat().st_size - 32) // frame_size)
                    if cur_frames >= spec.wal_committed_frames:
                        plain_wal_bytes = plain_wal_path.read_bytes()
                        break
        finally:
            conn.close()

        header = plain_wal_bytes[:32]
        magic, _version, _pgsz, _ckpt, salt1, salt2, _h0, _h1 = struct.unpack(">8I", header)
        big_endian = magic == WAL_MAGIC_BE
        checksum = _wal._checksum_bytes(header[:24], big_endian=big_endian)
        out = bytearray(header[:24] + struct.pack(">II", *checksum))

        n_plain_frames = (len(plain_wal_bytes) - 32) // frame_size
        last_commit_idx = 0
        last_commit_size = logical_pages
        last_commit_cksum = checksum
        for idx in range(n_plain_frames):
            off = 32 + idx * frame_size
            fhdr = plain_wal_bytes[off : off + 24]
            plain_page = plain_wal_bytes[off + 24 : off + frame_size]
            page_no, db_size = struct.unpack(">II", fhdr[:8])
            enc_page = _encrypt_page(
                plain_page, page_key, mac_key, salt, page_no, AES, os.urandom(16)
            )
            checksum = _wal._checksum_bytes(
                fhdr[:8] + enc_page, checksum, big_endian=big_endian
            )
            out += fhdr[:8]
            out += struct.pack(">II", salt1, salt2)
            out += struct.pack(">II", *checksum)
            out += enc_page
            if db_size > 0:
                last_commit_idx = idx + 1
                last_commit_size = db_size
                last_commit_cksum = checksum

        committed_count = last_commit_idx
        written_frames = n_plain_frames
    else:
        # Checkpointed WAL: valid header + old-generation stale frames (0 committed).
        magic = WAL_MAGIC_LE
        big_endian = False
        salt1 = rng.getrandbits(32) or 0x11223344
        salt2 = rng.getrandbits(32) or 0x55667788
        header_24 = struct.pack(">6I", magic, WAL_VERSION, PAGE_SZ, 1, salt1, salt2)
        checksum = _wal._checksum_bytes(header_24, big_endian=False)
        out = bytearray(header_24 + struct.pack(">II", *checksum))
        committed_count = 0
        last_commit_idx = 0
        last_commit_size = logical_pages
        last_commit_cksum = (0, 0)
        written_frames = 0

    # Pad remaining WAL slots up to target_phys_frames with stale-salt frames
    # (reproduces WCDB's preallocated 4 MiB WAL ring buffer after wraparound).
    if written_frames < target_phys_frames:
        stale_salt1 = salt1 ^ 0xA5A5A5A5
        stale_hdr = (
            struct.pack(">II", 2, 0)
            + struct.pack(">II", stale_salt1, salt2)
            + struct.pack(">II", 0, 0)
        )
        stale_page = os.urandom(PAGE_SZ)
        stale_frame = stale_hdr + stale_page
        pad_count = target_phys_frames - written_frames
        out += stale_frame * pad_count
        written_frames += pad_count

    wal_path.write_bytes(out)

    if spec.wal_shm_mode != "none":
        shm_bytes = _build_shm_bytes(
            mx_frame=last_commit_idx,
            n_page=last_commit_size if last_commit_idx > 0 else 0,
            frame_checksum=last_commit_cksum if last_commit_idx > 0 else (0, 0),
            salt1=salt1,
            salt2=salt2,
            big_endian_checksum=big_endian,
            stale=(spec.wal_shm_mode == "stale"),
        )
        shm_path.write_bytes(shm_bytes)

    return {
        "wal_bytes": wal_path.stat().st_size,
        "wal_physical_frames": written_frames,
        "wal_committed_frames": committed_count,
        "shm_mode": spec.wal_shm_mode,
    }


def _generate_one_shard(task) -> dict:
    """Worker entrypoint: generate plaintext DB, encrypt it, and attach WAL/SHM."""
    (
        index,
        spec,
        wxid_dir,
        scratch_dir,
        enc_key,
        contact_rows,
        chatroom_rows,
        seed,
    ) = task
    started = time.perf_counter()
    plain_path = scratch_dir / f"plain-{index}-{spec.name}"
    enc_path = wxid_dir / spec.rel_path
    target_bytes = int(round(spec.target_mb * 1e6))

    try:
        if spec.kind == "contact":
            db_stats = build_plaintext_contact_db(
                plain_path,
                target_bytes,
                contact_rows=contact_rows,
                chatroom_rows=chatroom_rows,
                seed=seed,
            )
        else:
            db_stats = build_plaintext_message_db(
                plain_path,
                target_bytes,
                num_tables=spec.msg_tables,
                shard_index=index,
                seed=seed,
            )

        salt = hashlib.sha256(f"salt-{seed}-{index}-{spec.name}".encode()).digest()[:16]
        logical_pages, page_key, mac_key = encrypt_db(
            plain_path,
            enc_path,
            enc_key,
            salt,
            zero_tail_pages=spec.zero_tail_pages,
        )
        wal_stats = _generate_wal_and_shm(
            plain_path,
            enc_path,
            spec=spec,
            logical_pages=logical_pages,
            page_key=page_key,
            mac_key=mac_key,
            salt=salt,
            top_table=db_stats["top_table"],
            seed=seed,
        )
        return {
            "index": index,
            "name": spec.name,
            "kind": spec.kind,
            "rel_path": str(spec.rel_path),
            "bytes": enc_path.stat().st_size,
            "logical_pages": logical_pages,
            "zero_tail_pages": spec.zero_tail_pages,
            "tables": db_stats["tables"],
            "indexes": db_stats["indexes"],
            "rows": db_stats["rows"],
            "zstd_rows": db_stats.get("zstd_rows", 0),
            **wal_stats,
            "gen_seconds": round(time.perf_counter() - started, 3),
        }
    finally:
        for suffix in ("", "-wal", "-shm"):
            p = plain_path if not suffix else plain_path.with_name(plain_path.name + suffix)
            p.unlink(missing_ok=True)


def generate_dataset(
    profile: DatasetProfile,
    fixture_dir: Path,
    *,
    enc_key: bytes,
    seed: int,
    workers: int,
) -> dict:
    """Materialize a realistic synthetic WeChat store under ``fixture_dir``."""
    fixture_dir = Path(fixture_dir)
    fixture_dir.mkdir(parents=True, exist_ok=True)
    wxid_name = f"wxid_synthetic_{profile.name}"
    wxid_dir = fixture_dir / wxid_name
    started = time.perf_counter()

    with tempfile.TemporaryDirectory(prefix="wechat-synth-gen-", dir=str(fixture_dir)) as tmp:
        scratch_dir = Path(tmp)
        tasks = [
            (
                index,
                spec,
                wxid_dir,
                scratch_dir,
                enc_key,
                profile.contact_rows,
                profile.chatroom_rows,
                seed,
            )
            for index, spec in enumerate(profile.shards)
        ]
        pool_workers = min(max(1, workers), len(tasks))
        if pool_workers == 1:
            shard_reports = [_generate_one_shard(task) for task in tasks]
        else:
            context = multiprocessing.get_context("fork") if os.name != "nt" else multiprocessing.get_context("spawn")
            with context.Pool(pool_workers) as pool:
                shard_reports = pool.map(_generate_one_shard, tasks)

    shard_reports.sort(key=lambda item: item["index"])
    manifest = {
        "schema_version": 2,
        "profile": profile.name,
        "description": profile.description,
        "seed": seed,
        "wxid_dir": wxid_name,
        "key_mode": "password-256k",
        "key_hex": enc_key.hex(),
        "zstd_enabled": _zstd_compress_fn() is not None,
        "generated_seconds": round(time.perf_counter() - started, 3),
        "total_main_bytes": sum(item["bytes"] for item in shard_reports),
        "total_wal_bytes": sum(item["wal_bytes"] for item in shard_reports),
        "total_logical_pages": sum(item["logical_pages"] for item in shard_reports),
        "total_rows": sum(item["rows"] for item in shard_reports),
        "shards": shard_reports,
    }
    (fixture_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return manifest


def resolve_fixture_shards(
    fixture_dir: Path,
    *,
    include_contact: bool = True,
) -> tuple[list[Path], Optional[dict]]:
    """Locate encrypted shards inside ``fixture_dir`` (supports v2 manifest & legacy layout)."""
    fixture_dir = Path(fixture_dir)
    manifest_path = fixture_dir / "manifest.json"
    if manifest_path.is_file():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        wxid_dir = fixture_dir / manifest["wxid_dir"]
        shards = []
        for entry in manifest["shards"]:
            if not include_contact and entry["kind"] == "contact":
                continue
            shards.append(wxid_dir / entry["rel_path"])
        return shards, manifest
    # Legacy fallback (encrypted-*.db)
    return sorted(fixture_dir.glob("encrypted-*.db")), None


# ─── Decryption variants under benchmark ─────────────────────────────────────

def _authenticated_page(page, page_key, mac_key, page_no, AES):
    """Authenticate and decrypt one page; mirrors wechat_db._decrypt_wechat_page."""
    prefix = 16 if page_no == 1 else 0
    hm = hmac.new(mac_key, page[prefix : PAGE_SZ - 64], hashlib.sha512)
    hm.update(struct.pack("<I", page_no))
    if not hmac.compare_digest(hm.digest(), page[PAGE_SZ - 64 :]):
        return None
    iv = page[PAGE_SZ - RESERVE : PAGE_SZ - 64]
    body = AES.new(page_key, AES.MODE_CBC, iv).decrypt(page[prefix : PAGE_SZ - RESERVE])
    if page_no == 1:
        return b"SQLite format 3\x00" + body + page[PAGE_SZ - RESERVE :]
    return body + page[PAGE_SZ - RESERVE :]


def _logical_page_count(plain_first_page: bytes):
    header_pages = int.from_bytes(plain_first_page[28:32], "big")
    if (
        0 < header_pages < 0xFFFFFFFF
        and plain_first_page[16:18] == b"\x10\x00"
        and plain_first_page[24:28] == plain_first_page[92:96]
    ):
        return header_pages
    return None


def decrypt_local(encrypted: Path, enc_key: bytes, output: Path, chunk_pages: int) -> bool:
    """Production semantics with the AES import hoisted and mac_key derived once."""
    AES = _aes()
    with open(encrypted, "rb") as src, open(output, "wb") as dst:
        first = src.read(PAGE_SZ)
        if len(first) < PAGE_SZ:
            return False
        page_key = wechat_db._effective_page_key(enc_key, first)
        if page_key is None:
            return False
        salt = first[:16]
        mac_key = hashlib.pbkdf2_hmac(
            "sha512", page_key, bytes(b ^ 0x3A for b in salt), 2, dklen=32
        )
        plain = _authenticated_page(first, page_key, mac_key, 1, AES)
        if plain is None:
            raise OSError("page 1 authentication failed")
        logical_pages = _logical_page_count(plain)
        dst.write(plain)
        pages = 1
        padding_pages = 0
        pending = bytearray()
        while True:
            chunk = src.read(PAGE_SZ * chunk_pages)
            if not chunk:
                break
            if len(chunk) % PAGE_SZ:
                raise OSError("encrypted DB has a truncated trailing page")
            for offset in range(0, len(chunk), PAGE_SZ):
                page = chunk[offset : offset + PAGE_SZ]
                page_no = pages + padding_pages + 1
                if logical_pages is not None and page_no > logical_pages:
                    if any(page):
                        raise OSError("nonzero data beyond authenticated database size")
                    padding_pages += 1
                    continue
                plain = _authenticated_page(page, page_key, mac_key, page_no, AES)
                if plain is None:
                    raise OSError(f"page {page_no} authentication failed")
                pending += plain
                pages += 1
            dst.write(pending)
            pending.clear()
        if logical_pages is not None and pages < logical_pages:
            raise OSError("encrypted DB is shorter than authenticated database size")
    wechat_db._apply_wechat_wal(
        encrypted.with_name(encrypted.name + "-wal"), page_key, salt, output
    )
    return True


def _decrypt_range(task):
    """Decrypt one contiguous page range and pwrite it at its final offset."""
    encrypted, output_fd, page_key, mac_key, first_page, last_page = task
    AES = _aes()
    chunk = bytearray()
    chunk_start = first_page
    with open(encrypted, "rb") as src:
        src.seek((first_page - 1) * PAGE_SZ)
        for page_no in range(first_page, last_page + 1):
            page = src.read(PAGE_SZ)
            if len(page) != PAGE_SZ:
                raise OSError(f"page {page_no} is truncated")
            plain = _authenticated_page(page, page_key, mac_key, page_no, AES)
            if plain is None:
                raise OSError(f"page {page_no} authentication failed")
            chunk += plain
            if len(chunk) >= PAGE_SZ * 64:
                os.pwrite(output_fd, chunk, (chunk_start - 1) * PAGE_SZ)
                chunk.clear()
                chunk_start = page_no + 1
    if chunk:
        os.pwrite(output_fd, chunk, (chunk_start - 1) * PAGE_SZ)
    return last_page - first_page + 1


def decrypt_parallel(encrypted: Path, enc_key: bytes, output: Path, workers: int) -> bool:
    """Same authentication contract, page ranges split across forked workers."""
    AES = _aes()
    file_size = encrypted.stat().st_size
    if file_size < PAGE_SZ:
        return False
    if file_size % PAGE_SZ:
        raise OSError("encrypted DB has a truncated trailing page")
    with open(encrypted, "rb") as src:
        first = src.read(PAGE_SZ)
    page_key = wechat_db._effective_page_key(enc_key, first)
    if page_key is None:
        return False
    salt = first[:16]
    mac_key = hashlib.pbkdf2_hmac(
        "sha512", page_key, bytes(b ^ 0x3A for b in salt), 2, dklen=32
    )
    plain = _authenticated_page(first, page_key, mac_key, 1, AES)
    if plain is None:
        raise OSError("page 1 authentication failed")
    logical_pages = _logical_page_count(plain)
    total_pages = file_size // PAGE_SZ
    if logical_pages is not None and total_pages < logical_pages:
        raise OSError("encrypted DB is shorter than authenticated database size")
    decrypt_pages = logical_pages if logical_pages is not None else total_pages

    # Fail closed if any trailing preallocated page beyond logical_pages is nonzero.
    if decrypt_pages < total_pages:
        with open(encrypted, "rb") as src:
            src.seek(decrypt_pages * PAGE_SZ)
            for _ in range(total_pages - decrypt_pages):
                if any(src.read(PAGE_SZ)):
                    raise OSError("nonzero data beyond authenticated database size")

    descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.pwrite(descriptor, plain, 0)
        if decrypt_pages > 1:
            per_worker = max(1, (decrypt_pages - 1) // workers)
            tasks = []
            start = 2
            while start <= decrypt_pages:
                end = min(decrypt_pages, start + per_worker - 1)
                tasks.append((encrypted, descriptor, page_key, mac_key, start, end))
                start = end + 1
            context = multiprocessing.get_context("fork")
            with context.Pool(min(workers, len(tasks))) as pool:
                pool.map(_decrypt_range, tasks)
    finally:
        os.close(descriptor)
    wechat_db._apply_wechat_wal(
        encrypted.with_name(encrypted.name + "-wal"), page_key, salt, output
    )
    return True


def _decrypt_shard(task):
    encrypted, output, enc_key = task
    return bool(decrypt_local(encrypted, enc_key, output, chunk_pages=1))


def decrypt_parallel_shards(shards, output_dir: Path, enc_key: bytes, workers: int) -> bool:
    """One forked worker per shard, each deriving its own page key."""
    tasks = [
        (encrypted, output_dir / f"plain-{index:02d}-{encrypted.name}", enc_key)
        for index, encrypted in enumerate(shards)
    ]
    context = multiprocessing.get_context("fork")
    with context.Pool(min(workers, len(tasks))) as pool:
        return all(pool.map(_decrypt_shard, tasks))


def run_variant(variant, shards, output_dir: Path, enc_key: bytes, workers: int) -> dict:
    output_dir.mkdir(parents=True, exist_ok=True)
    started = time.perf_counter()
    per_shard = []
    ok = True
    if variant == "rust" and wechat_db._wechat_native.backend() is None:
        raise SystemExit("rust variant requires native/wechat_decrypt_rs/build.sh")
    if variant == "parallel-shards":
        for index, encrypted in enumerate(shards):
            (output_dir / f"plain-{index:02d}-{encrypted.name}").unlink(missing_ok=True)
        ok = decrypt_parallel_shards(shards, output_dir, enc_key, workers)
    else:
        for index, encrypted in enumerate(shards):
            output = output_dir / f"plain-{index:02d}-{encrypted.name}"
            output.unlink(missing_ok=True)
            shard_started = time.perf_counter()
            if variant in ("production", "rust"):
                result = wechat_db._decrypt_db_v4_snapshot(encrypted, enc_key, output)
            elif variant == "hoisted":
                result = decrypt_local(encrypted, enc_key, output, chunk_pages=1)
            elif variant == "batched":
                result = decrypt_local(encrypted, enc_key, output, chunk_pages=256)
            elif variant == "parallel":
                result = decrypt_parallel(encrypted, enc_key, output, workers)
            else:
                raise SystemExit(f"unknown variant {variant}")
            ok = ok and bool(result)
            per_shard.append(time.perf_counter() - shard_started)
    elapsed = time.perf_counter() - started
    return {
        "variant": variant,
        "ok": bool(ok),
        "elapsed": elapsed,
        "per_shard": per_shard,
        "bytes": sum(shard.stat().st_size for shard in shards),
        "peak_rss_mb": vm_hwm_mb(),
    }


def run_pipeline(mode, shards, fixture_dir, manifest, output_dir, enc_key):
    """Measure exclusive wall time at production call boundaries in a fresh process."""
    stages = dict.fromkeys(("initialize", "kdf", "snapshot", "decrypt", "wal", "query"), 0.0)
    # Attribute overlapping wall intervals once, to the most specific
    # active stage. Worker decrypt includes interpreter startup and WAL replay.
    priority = ("kdf", "wal", "decrypt", "snapshot", "initialize", "query")
    active = dict.fromkeys(priority, 0)
    lock = threading.Lock()
    last_change = time.perf_counter()

    def transition(stage, change):
        nonlocal last_change
        with lock:
            now = time.perf_counter()
            for name in priority:
                if active[name]:
                    stages[name] += now - last_change
                    break
            last_change = now
            active[stage] += change

    @contextmanager
    def measure(stage):
        transition(stage, 1)
        try:
            yield
        finally:
            transition(stage, -1)

    def timed(fn, stage):
        def wrapper(*args, **kwargs):
            with measure(stage):
                return fn(*args, **kwargs)
        return wrapper

    per_shard = []
    rows = None
    ok = True
    with ExitStack() as stack:
        for name, stage in (
            ("_decrypt_db_v4", "snapshot"),
            ("_decrypt_db_v4_snapshot", "decrypt"),
            ("_decrypt_in_worker", "decrypt"),
            ("_effective_page_keys", "kdf"),
            ("_apply_wechat_wal", "wal"),
        ):
            fn = getattr(wechat_db, name)
            stack.enter_context(patch.object(wechat_db, name, timed(fn, stage)))

        start = time.perf_counter()
        if mode == "end_to_end_reader":
            if not manifest:
                raise ValueError("end_to_end_reader requires a generated manifest")
            account = manifest["wxid_dir"]
            stack.enter_context(patch.object(
                wechat_db, "load_cached_wechat_key_for_account", lambda _: enc_key,
            ))
            if not any(path.name == "contact.db" for path in shards):
                from chatlog_keeper.wechat_contacts import WeChatContactResolver
                stack.enter_context(patch.object(WeChatContactResolver, "_contact_db_path", lambda _: None))
            reader = wechat_db.WeChatDBReader(fixture_dir, account, allow_live_key_extract=False)
            with measure("initialize"):
                ok = reader.initialize() and set(reader.enc_keys) == {
                    path for path in shards if path.name.startswith("message_")
                }
            if ok:
                with measure("query"):
                    # First synthetic group on shard zero, shared by every profile.
                    page = reader.read_conversation_page(
                        conversation_id="50000000@chatroom", since_ts=0, page_size=500,
                    )
                rows = len(page.messages)
                ok = rows > 0
        else:
            for index, path in enumerate(shards):
                shard_start = time.perf_counter()
                if mode == "snapshot_only":
                    with measure("snapshot"), _snapshot.snapshot_db_family(path):
                        pass
                else:
                    plain = output_dir / f"plain-{index:02d}-{path.name}"
                    if not wechat_db._decrypt_db_v4(path, enc_key, plain):
                        ok = False
                        break
                per_shard.append(time.perf_counter() - shard_start)
        elapsed = time.perf_counter() - start
    return {
        "variant": mode, "ok": ok, "elapsed": elapsed, "per_shard": per_shard,
        "bytes": sum(path.stat().st_size for path in shards), "stages_seconds": stages,
        "rows_returned": rows, "peak_rss_mb": vm_hwm_mb(),
    }


def _tree_rss_bytes(pid):
    """Sum current Linux RSS for a process and its live descendants."""
    page_size = os.sysconf("SC_PAGE_SIZE")
    pending = [pid]
    visited = set()
    pages = 0
    while pending:
        current = pending.pop()
        if current in visited:
            continue
        visited.add(current)
        proc = Path("/proc") / str(current)
        try:
            pages += int((proc / "statm").read_text().split()[1])
            for children in (proc / "task").glob("*/children"):
                pending.extend(map(int, children.read_text().split()))
        except (FileNotFoundError, ProcessLookupError):
            continue
    return pages * page_size


def timed_subprocess(
    variant: str,
    fixture_dir: Path,
    output_dir: Path,
    workers: int,
    *,
    include_contact: bool,
) -> dict:
    environment = dict(os.environ, BENCH_KEY_HEX=os.environ["BENCH_KEY_HEX"])
    cmd = [
        sys.executable,
        str(Path(__file__).resolve()),
        "--phase",
        "decrypt",
        "--variant",
        variant,
        "--fixture-dir",
        str(fixture_dir),
        "--out",
        str(output_dir),
        "--workers",
        str(workers),
    ]
    if not include_contact:
        cmd.append("--message-only")
    peak = 0
    with subprocess.Popen(
        cmd, env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    ) as process:
        while True:
            if sys.platform == "linux":
                peak = max(peak, _tree_rss_bytes(process.pid))
            try:
                stdout, stderr = process.communicate(timeout=0.01)
                break
            except subprocess.TimeoutExpired:
                continue
        if process.returncode:
            raise SystemExit(f"{variant} subprocess failed ({process.returncode}):\n{stderr}\n{stdout}")
    result = json.loads(stdout.strip().splitlines()[-1])
    result["peak_rss_mb"] = max(result["peak_rss_mb"], peak / (1024 ** 2))
    return result


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _verify_decrypted_sqlite(output_dir: Path, shards: list[Path]) -> tuple[bool, str]:
    """Verify every decrypted DB opens cleanly in SQLite and passes quick_check."""
    for index, encrypted in enumerate(shards):
        plain = output_dir / f"plain-{index:02d}-{encrypted.name}"
        if not plain.is_file():
            return False, f"missing decrypted file {plain.name}"
        conn = sqlite3.connect(plain)
        try:
            check = conn.execute("PRAGMA quick_check(1)").fetchone()
            if not check or check[0] != "ok":
                return False, f"{encrypted.name}: PRAGMA quick_check -> {check}"
        finally:
            conn.close()
    return True, "ok"


def _print_manifest_summary(manifest: dict, fixture_dir: Path) -> None:
    main_mb = manifest["total_main_bytes"] / 1e6
    wal_mb = manifest["total_wal_bytes"] / 1e6
    print(
        f"dataset [{manifest['profile']}]: {len(manifest['shards'])} DBs, "
        f"{manifest['total_logical_pages']:,} pages, "
        f"{main_mb:.1f} MB main + {wal_mb:.1f} MB WAL, "
        f"{manifest['total_rows']:,} rows "
        f"(zstd={'on' if manifest['zstd_enabled'] else 'off'}) "
        f"in {manifest['generated_seconds']:.1f}s -> {fixture_dir}",
        flush=True,
    )
    for s in manifest["shards"]:
        tail = f", zero_tail={s['zero_tail_pages']}p" if s["zero_tail_pages"] else ""
        print(
            f"  {s['name']:14s} {s['bytes']/1e6:7.2f} MB ({s['logical_pages']:6,d}p{tail}) "
            f"wal={s['wal_bytes']/1e6:5.2f} MB (commit={s['wal_committed_frames']:3d}, shm={s['shm_mode']:5s}) "
            f"tables={s['tables']:2d} idx={s['indexes']:3d} rows={s['rows']:9,d}",
            flush=True,
        )


def _run_benchmark(
    fixture_dir: Path,
    *,
    variants: tuple[str, ...],
    repeat: int,
    workers: int,
    include_contact: bool,
    json_out: Optional[Path] = None,
) -> int:
    shards, manifest = resolve_fixture_shards(
        fixture_dir, include_contact=include_contact
    )
    if not shards:
        print(f"FAIL: no encrypted shards found in {fixture_dir}", flush=True)
        return 1

    if manifest and "key_hex" in manifest:
        enc_key = bytes.fromhex(manifest["key_hex"])
        os.environ["BENCH_KEY_HEX"] = manifest["key_hex"]
    elif "BENCH_KEY_HEX" in os.environ:
        enc_key = bytes.fromhex(os.environ["BENCH_KEY_HEX"])
    else:
        print("FAIL: BENCH_KEY_HEX not set and manifest.json missing key_hex", flush=True)
        return 1

    # Verify WeChatDBReader discovery compatibility if v2 layout is present
    if manifest:
        wxid_dirs = wechat_db.find_wxid_dirs(fixture_dir)
        discovered_msgs = wechat_db.find_msg_databases(wxid_dirs[0]) if wxid_dirs else []
        expected_msgs = sum(1 for s in manifest["shards"] if s["kind"] == "message")
        if len(discovered_msgs) != expected_msgs:
            print(
                f"FAIL: WeChatDBReader discovered {len(discovered_msgs)} msg DBs, expected {expected_msgs}",
                flush=True,
            )
            return 1

    total_bytes = sum(shard.stat().st_size for shard in shards)
    total_pages = total_bytes // PAGE_SZ
    size_mb = total_bytes / 1e6

    with open(shards[0], "rb") as handle:
        first_page = handle.read(PAGE_SZ)
    if wechat_db._effective_page_key(enc_key, first_page) is None:
        print("FAIL: synthetic database does not authenticate with the production key check", flush=True)
        return 1
    print(
        f"\nbenchmark target: {len(shards)} DBs, {total_pages:,} physical pages, "
        f"{size_mb:.1f} MB, workers={workers}, repeat={repeat}",
        flush=True,
    )
    print("page-1 authentication: OK (password mode, 256000-round PBKDF2)\n", flush=True)

    with tempfile.TemporaryDirectory(prefix="wechat-bench-out-") as out_tmp:
        output_dir = Path(out_tmp)
        reference = None
        baseline = None
        reports = {}
        for variant in variants:
            runs = [
                timed_subprocess(
                    variant,
                    fixture_dir,
                    output_dir,
                    workers,
                    include_contact=include_contact,
                )
                for _ in range(repeat)
            ]
            if not all(run["ok"] for run in runs):
                print(f"{variant}: FAILED", flush=True)
                return 1
            if variant not in ("snapshot_only", "end_to_end_reader"):
                digests = [
                    _sha256_file(output_dir / f"plain-{index:02d}-{shard.name}")
                    for index, shard in enumerate(shards)
                ]
                if reference is None:
                    baseline = variant
                    reference = digests
                elif digests != reference:
                    print(f"{variant}: OUTPUT MISMATCH against {baseline}", flush=True)
                    return 1
                if variant == baseline or variant == "rust":
                    sqlite_ok, sqlite_msg = _verify_decrypted_sqlite(output_dir, shards)
                    if not sqlite_ok:
                        print(f"{variant}: SQLITE INTEGRITY FAILED ({sqlite_msg})", flush=True)
                        return 1

            best_run = min(runs, key=lambda run: run["elapsed"])
            best = best_run["elapsed"]
            median = statistics.median(run["elapsed"] for run in runs)
            rss = max(run["peak_rss_mb"] for run in runs)
            match_label = ""
            if variant == baseline:
                match_label = "baseline (SQLite quick_check OK)"
            elif variant not in ("snapshot_only", "end_to_end_reader"):
                match_label = f"output matches {baseline}"
            reports[variant] = {
                "best_seconds": best, "median_seconds": median, "peak_rss_mb": rss,
                "runs": runs,
            }
            print(
                f"{variant:16s} best {best:7.3f}s  median {median:7.3f}s  "
                f"{total_pages / best:9,.0f} pages/s  {size_mb / best:7.1f} MB/s  "
                f"peak RSS {rss:6.1f} MiB  {match_label}",
                flush=True,
            )
            if "stages_seconds" in best_run:
                detail = "  ".join(
                    f"{stage}={seconds:.4f}s" for stage, seconds in best_run["stages_seconds"].items()
                )
                print(f"{'':16s} stages: {detail}")
            if best_run["per_shard"]:
                detail = "  ".join(f"{value:.3f}s" for value in best_run["per_shard"])
                print(f"{'':16s} per DB: {detail}", flush=True)
    if json_out:
        report = {
            "schema_version": 1, "platform": sys.platform, "workers": workers,
            "repeat": repeat, "include_contact": include_contact,
            "profile": manifest["profile"] if manifest else "legacy",
            "seed": manifest["seed"] if manifest else None, "main_bytes": total_bytes,
            "shards": [path.name for path in shards],
            "wal_bytes": sum(
                wal.stat().st_size for path in shards
                if (wal := path.with_name(path.name + "-wal")).is_file()
            ),
            "zstd_enabled": manifest.get("zstd_enabled") if manifest else None,
            "rss_method": "parent VmHWM or maximum sampled process-tree RSS (10 ms), MiB",
            "baseline": baseline, "results": reports,
        }
        json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Realistic synthetic WeChat 4.x dataset generator and decryption benchmark."
    )
    parser.add_argument(
        "--phase",
        choices=("all", "generate", "benchmark", "decrypt"),
        default="all",
    )
    parser.add_argument(
        "--profile",
        choices=tuple(PROFILES),
        default="medium",
        help="Dataset tier: small (~41 MB), medium (~601 MB, 1:1 local mirror), large (~1.92 GB), shard, or export.",
    )
    parser.add_argument(
        "--sizes",
        help="Custom comma-separated message shard sizes in MB (overrides --profile).",
    )
    parser.add_argument("--seed", type=int, default=20261209)
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--workers", type=int, default=os.cpu_count() or 4)
    parser.add_argument(
        "--variants",
        help=f"Comma-separated subset of variants ({','.join(VARIANTS + OPTIONAL_VARIANTS + PIPELINE_MODES)}).",
    )
    parser.add_argument("--variant", choices=VARIANTS + OPTIONAL_VARIANTS + PIPELINE_MODES)
    parser.add_argument("--fixture-dir", help="Directory to write or read the synthetic dataset.")
    parser.add_argument("--out", help="Output directory (internal --phase decrypt only).")
    parser.add_argument(
        "--message-only",
        action="store_true",
        help="Benchmark only message_*.db shards and skip contact.db.",
    )
    parser.add_argument("--json-out", type=Path, help="Write benchmark summaries and individual runs as JSON.")
    args = parser.parse_args()
    if args.repeat < 1:
        parser.error("--repeat must be positive")

    include_contact = not args.message_only

    if args.phase == "decrypt":
        fixture_dir = Path(args.fixture_dir)
        shards, _manifest = resolve_fixture_shards(
            fixture_dir, include_contact=include_contact
        )
        if args.variant in PIPELINE_MODES:
            result = run_pipeline(
                args.variant, shards, fixture_dir, _manifest, Path(args.out),
                bytes.fromhex(os.environ["BENCH_KEY_HEX"]),
            )
        else:
            # Preserve historical Python baselines including KDF and WAL checksum.
            backend = nullcontext() if args.variant == "rust" else patch.object(
                wechat_db._wechat_native, "backend", lambda: None
            )
            with backend:
                result = run_variant(
                    args.variant,
                    shards,
                    Path(args.out),
                    bytes.fromhex(os.environ["BENCH_KEY_HEX"]),
                    args.workers,
                )
        print(json.dumps(result))
        return 0 if result["ok"] else 1

    variants = (
        tuple(v.strip() for v in args.variants.split(",") if v.strip())
        if args.variants
        else VARIANTS + PIPELINE_MODES
    )
    for v in variants:
        if v not in VARIANTS + OPTIONAL_VARIANTS + PIPELINE_MODES:
            raise SystemExit(f"unknown variant {v!r}; choose from {VARIANTS + OPTIONAL_VARIANTS + PIPELINE_MODES}")

    if args.phase == "benchmark":
        if not args.fixture_dir:
            raise SystemExit("--phase benchmark requires --fixture-dir")
        fixture_dir = Path(args.fixture_dir)
        manifest_path = fixture_dir / "manifest.json"
        if not manifest_path.is_file() and not args.variants:
            variants = VARIANTS
        if manifest_path.is_file():
            _print_manifest_summary(
                json.loads(manifest_path.read_text(encoding="utf-8")), fixture_dir
            )
        return _run_benchmark(
            fixture_dir,
            variants=variants,
            json_out=args.json_out,
            repeat=args.repeat,
            workers=args.workers,
            include_contact=include_contact,
        )

    if args.sizes:
        custom_sizes = [float(value) for value in args.sizes.split(",")]
        profile = DatasetProfile(
            name="custom",
            description=f"Custom {len(custom_sizes)}-shard synthetic WeChat dataset",
            contact_rows=0,
            chatroom_rows=0,
            shards=tuple(
                ShardSpec(
                    f"message_{idx}.db",
                    "message",
                    size_mb,
                    msg_tables=24,
                    wal_mb=FOUR_MIB_WAL_MB if idx == 0 else 0.0,
                    wal_committed_frames=16 if idx == 0 else 0,
                    wal_shm_mode="valid" if idx == 0 else "none",
                )
                for idx, size_mb in enumerate(custom_sizes)
            ),
        )
    else:
        profile = PROFILES[args.profile]

    # Deterministic key when seeded so generated datasets are reproducible.
    enc_key = hashlib.sha256(f"synthetic-wechat-key-{args.seed}-{profile.name}".encode()).digest()
    os.environ["BENCH_KEY_HEX"] = enc_key.hex()

    if args.phase == "generate":
        if not args.fixture_dir:
            raise SystemExit("--phase generate requires --fixture-dir")
        fixture_dir = Path(args.fixture_dir)
        manifest = generate_dataset(
            profile,
            fixture_dir,
            enc_key=enc_key,
            seed=args.seed,
            workers=args.workers,
        )
        _print_manifest_summary(manifest, fixture_dir)
        return 0

    # --phase all
    if args.fixture_dir:
        fixture_dir = Path(args.fixture_dir)
        manifest = generate_dataset(
            profile,
            fixture_dir,
            enc_key=enc_key,
            seed=args.seed,
            workers=args.workers,
        )
        _print_manifest_summary(manifest, fixture_dir)
        return _run_benchmark(
            fixture_dir,
            variants=variants,
            json_out=args.json_out,
            repeat=args.repeat,
            workers=args.workers,
            include_contact=include_contact,
        )

    with tempfile.TemporaryDirectory(prefix=f"wechat-bench-{profile.name}-") as temporary:
        fixture_dir = Path(temporary) / "fixture"
        manifest = generate_dataset(
            profile,
            fixture_dir,
            enc_key=enc_key,
            seed=args.seed,
            workers=args.workers,
        )
        _print_manifest_summary(manifest, fixture_dir)
        return _run_benchmark(
            fixture_dir,
            variants=variants,
            json_out=args.json_out,
            repeat=args.repeat,
            workers=args.workers,
            include_contact=include_contact,
        )


if __name__ == "__main__":
    raise SystemExit(main())
