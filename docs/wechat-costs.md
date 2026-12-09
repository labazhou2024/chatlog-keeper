# Linux 微信合成 reader 成本实验

## 复跑

在仓库根目录使用 Linux、Python 3.12、支持锁文件的 Rust 工具链（本次为 rustc 1.98.1）。在同一文件系统上为合成输入、快照和临时明文预留约 10 GB。以下命令将原型编译到本地 bench 使用的库中。

```bash
python -m pip install -r requirements.txt pytest
export PYTHONHASHSEED=0 RAYON_NUM_THREADS=8
cargo build --manifest-path native/wechat_decrypt_rs/Cargo.toml --release --locked --features bench
cp native/wechat_decrypt_rs/target/release/libchatlog_wechat_decrypt.so chatlog_keeper/scripts/
work=$(mktemp -d)
for profile in medium large; do
    python bench/synthetic_wechat_bench.py --phase generate --profile "$profile" \
        --seed 20261209 --workers 8 --fixture-dir "$work/$profile"
done
python bench/wechat_costs.py "$work" --output "$work/report.json"
python -m pytest -q tests/test_snapshot.py tests/test_synthetic_wechat_bench.py
```

## 测量口径

- 主机为 Intel i7-11800H，Linux 可见 16 个逻辑 CPU。reader 最多同时处理 8 个分片，共享 8 个 Rayon 线程。medium 和 large 的主库分别为 598 MB 和 1,911 MB。全部数据来自合成生成器。随机 IV 会使跨次生成的文件摘要不同，每次比较均使用同一份密文。
- 每种模式运行三次，交替安排基线与原型，每次启动新的 Python 进程，使用同一临时文件系统。计时从构建 reader 开始，包含初始化、快照、解密、WAL 重放和查询，止于第一页消息返回。JSON 中保留每次返回行数、阶段墙钟时间和进程 VmHWM（MiB）。
- 应用缓存冷启动。计时前顺序读取各输入文件以预热操作系统页缓存，系统可以自行回收页面。写出计时截至写入私有临时文件，未强制刷盘。结果适用于这种缓存和存储条件。
- 最大分片在独立进程直接解密。第二次删除上次明文，仅保留已认证的派生密钥。KDF 计数只含 256,000 轮调用，第一页认证时间含主库选钥和解密时的 HMAC。原生读写字节和计时从第二页开始。批内认证和 AES 的时间包含等待所有 Rayon 工作完成的墙钟时间；stream_cpu_s 累加这次原生调用期间整个进程各线程的 CPU 时间。RSS 是进程启动以来的高水位。
- WAL 三组共享同一个约 183 MB 主库。短提交在同一 WAL 的首个真正提交标记处截止，长短两组保留等长的物理文件和与各自提交边界一致的 SHM。批量路径沿用生产的提交边界选择和过期 SHM 恢复，每批最多 256 帧。第一遍验证所有已提交帧的 HMAC；第二遍重新读取、认证并解密，按顺序写入私有文件，再按最终提交大小截断并核对快照标识。
- 摘要与 SQLite quick_check 在计时之外逐库验证。每个场景都比较 Python 回退、当前 Rust 后端和对应原型。原始样本见 [JSON 报告](../bench/results/wechat-costs-linux.json)。

## 实测结果与取舍

首批均返回 500 条消息。下表为三次首批延迟的中位数，括号内为最大值减最小值。RSS 取三次运行中的最高值。

| 合成规模 | 4 MiB 单缓冲，秒 | 两个 4 MiB 缓冲，秒 | 峰值 RSS，单 / 双 MiB |
| --- | ---: | ---: | ---: |
| medium | 0.649（0.181） | 0.608（0.078） | 57.9 / 82.0 |
| large | 2.264（0.783） | 2.012（0.027） | 67.1 / 98.4 |

同库冷派生均实测调用一次，medium 和 large 分别耗时 105 ms 和 107 ms；已验证密钥命中时调用次数均为零。两库主文件第一页的 HMAC 总耗时冷态约 0.10 ms，命中时约 0.04 ms。这个对照解释了 password-mode 下约 0.1 秒的固定成本。

| 最大分片冷解密 | 原生读取 | 批内 HMAC/AES 墙钟 | 临时文件写出 | 整库单 / 双缓冲 |
| --- | ---: | ---: | ---: | ---: |
| medium，message_2.db | 64 ms | 56 ms | 20 ms | 263 / 181 ms |
| large，message_3.db | 81 ms | 106 ms | 46 ms | 348 / 247 ms |

这两个样本中读写占三个原生阶段墙钟之和的 55%–60%，值得尝试与认证解密重叠。双缓冲缩短了独立分片的解密时间和 reader 的中位首批延迟，但 reader 峰值 RSS 增加了 24–31 MiB。独立分片每种模式只计时一次，三次 reader 基线的极差也超过了中位数差值。双缓冲保留为 bench 原型；继续评估时应优先测高并发分片下的内存预算与存储差异。

| WAL 场景 | 物理 / 已提交帧 | WAL 阶段中位数，逐帧 / 批量 | 首批中位数，逐帧 / 批量 | 峰值 RSS，逐帧 / 批量 |
| --- | ---: | ---: | ---: | ---: |
| 无 WAL | 0 / 0 | 0.26 / 0.08 ms | 313 / 288 ms | 37.9 / 37.8 MiB |
| 短提交 | 4368 / 25 | 2.53 / 1.18 ms | 297 / 309 ms | 37.9 / 37.7 MiB |
| 高提交 | 4368 / 4113 | 268 / 80 ms | 565 / 405 ms | 37.8 / 37.7 MiB |

高提交场景下，批量重放使首批中位延迟下降约 28%，值得优先评估按实际提交帧数启用。短提交的阶段收益只有约 1 ms，无 WAL 对照也有明显的端到端波动。这两个非零提交点用于初筛；下文用八档提交帧数确定默认切换条件。所有场景的逐库摘要均与 Python 相同，SQLite quick_check 均通过。

## 活跃 WAL 的默认切换条件

以下实验可用普通 release 构建独立复跑。命令会生成一个合成主库，在同一份 WAL 的八个实际提交边界截取前缀。每档物理帧数相同。每对样本分别启动两个全新 reader，交替安排逐帧或批量路径先运行，共八对。首批时间含主库解密和首批 500 条消息查询。

```bash
sh native/wechat_decrypt_rs/build.sh
work=$(mktemp -d)
RAYON_NUM_THREADS=8 PYTHONHASHSEED=0 python bench/wechat_costs.py "$work" \
    --wal-threshold --output "$work/wal-threshold.json"
```

| 实际提交帧数 | 首批中位数，逐帧 / 批量（ms） | WAL 中位数，逐帧 / 批量（ms） | 批量首批更快的配对数 |
| ---: | ---: | ---: | ---: |
| 25 | 294 / 296 | 2.2 / 1.5 | 5/8 |
| 72 | 293 / 294 | 5.2 / 2.1 | 5/8 |
| 141 | 308 / 303 | 9.4 / 3.3 | 5/8 |
| 271 | 312 / 296 | 16.9 / 6.1 | 6/8 |
| 525 | 324 / 315 | 33.2 / 11.0 | 6/8 |
| 1043 | 363 / 320 | 66.1 / 20.1 | 8/8 |
| 2054 | 420 / 335 | 127.6 / 39.2 | 8/8 |
| 4113 | 553 / 388 | 256.8 / 76.2 | 8/8 |

普通 Linux 原生库从 **1,024 个已提交帧**起自动使用批量重放。525 帧时首批中位数只差 9 ms，八对中有两对逐帧更快。到 1,043 帧，两种路径相差 43 ms，从这一档起连续三档都在八对中全部获益。1,024 是按整批取的工程阈值，精确交叉点会随硬件、线程数和存储条件变化。两种路径都以通过校验的提交边界为准，未提交尾帧不计入阈值。

本次复测使用普通 release 库、ZFS 工作目录和预热的输入页缓存，每档均与 Python 对照 SHA-256 和 SQLite quick_check。首批、WAL 阶段和峰值 RSS 的逐次记录见[阈值实验 JSON](../bench/results/wal-threshold-linux.json)。
