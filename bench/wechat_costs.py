"""Linux synthetic cost study. See docs/wechat-costs.md for reproduction."""

import argparse
import ctypes
import json
import os
import platform
import statistics
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from bench import synthetic_wechat_bench as bench

db = bench.wechat_db


def wal_matrix(root, seed, targets=None):
    """Keep the encrypted main DB identical and shorten WAL only at a real commit."""
    spec = bench.ShardSpec(
        "message_0.db", "message", 183, wal_mb=18, wal_committed_frames=4096, wal_shm_mode="valid"
    )
    profile = bench.DatasetProfile("wal", "single shard active WAL", (spec,))
    with tempfile.TemporaryDirectory(dir=root) as scratch:
        scratch = Path(scratch)
        manifest = bench.generate_dataset(
            profile, scratch, enc_key=bytes(range(32)), seed=seed, workers=1
        )
        entry = manifest["shards"][0]
        rel = Path(manifest["wxid_dir"]) / entry["rel_path"]
        source = scratch / rel
        raw = Path(str(source) + "-wal").read_bytes()
        salts = struct.unpack(">II", raw[16:24])
        if targets is None:
            targets = {"none": 0, "short": 1, "high": entry["wal_committed_frames"]}
        for label, target in targets.items():
            dest = root / label / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            os.link(source, dest)
            if target:
                for count in range(target, entry["wal_committed_frames"] + 1):
                    offset = 32 + (count - 1) * 4120
                    if int.from_bytes(raw[offset + 4 : offset + 8], "big"):
                        break
                else:
                    raise ValueError(f"no commit at or above {target} frames")
                offset = 32 + (count - 1) * 4120
                end = offset + 4120
                # Same physical length, with stale zero preallocation after mxFrame.
                Path(str(dest) + "-wal").write_bytes(raw[:end] + bytes(len(raw) - end))
                Path(str(dest) + "-shm").write_bytes(
                    bench._build_shm_bytes(
                        mx_frame=count,
                        n_page=int.from_bytes(raw[offset + 4 : offset + 8], "big"),
                        frame_checksum=struct.unpack(">II", raw[offset + 16 : offset + 24]),
                        salt1=salts[0],
                        salt2=salts[1],
                        big_endian_checksum=int.from_bytes(raw[:4], "big") == bench.WAL_MAGIC_BE,
                    )
                )
            plan = bench._wal.inspect_wal(Path(str(dest) + "-wal"))
            wal_bytes = len(raw) if plan.present else 0
            shard = dict(
                entry,
                wal_physical_frames=plan.physical_frames,
                wal_committed_frames=plan.frames_to_apply,
                wal_bytes=wal_bytes,
                shm_mode="valid" if plan.used_shm else "none",
            )
            variant = dict(manifest, shards=[shard], total_wal_bytes=wal_bytes)
            (root / label / "manifest.json").write_text(json.dumps(variant))


def pipe_enabled():
    lib = db._wechat_native.backend()
    pipe = lib.wechat_stream_pipe_v1
    pipe.argtypes = lib.wechat_stream_v1.argtypes
    pipe.restype = ctypes.c_int64
    return patch.object(lib, "wechat_stream_v1", pipe)


def scalar_wal():
    return patch.object(db._wechat_native, "wal_batch_decryptor", lambda *args: None)


def batch_wal():
    if not hasattr(db._wechat_native.backend(), "wechat_wal_batch_v1"):
        raise RuntimeError("rebuild native library for batch WAL replay")
    return patch.object(db._wechat_native, "WAL_BATCH_MIN_FRAMES", 1)


def shard_cost(path, key, out, label):
    lib = db._wechat_native.backend()
    profiled = lib.wechat_stream_profile_v1
    profiled.argtypes = [*lib.wechat_stream_v1.argtypes, ctypes.POINTER(ctypes.c_uint64)]
    profiled.restype = ctypes.c_int64
    stats = {"mode": label, "kdf_calls": 0, "kdf_s": 0.0, "page1_auth_s": 0.0}
    counters = (ctypes.c_uint64 * 3)()

    def wrap(fn, field):
        def call(*args):
            start = time.perf_counter()
            result = fn(*args)
            if field != "page1_auth_s" or (args[2] == 1 and "read_bytes" not in stats):
                stats[field] += time.perf_counter() - start
            if field == "kdf_s":
                stats["kdf_calls"] += 1
            return result

        return call

    def stream(src, dst, aes, mac, logical):
        start = time.process_time()
        pages = profiled(src, dst, aes, mac, logical, counters)
        stats["stream_cpu_s"] = time.process_time() - start
        stats["read_bytes"] = os.fstat(src).st_size - 4096
        stats["write_bytes"] = (pages - 1) * 4096
        return pages

    out.unlink(missing_ok=True)
    with (
        patch.object(lib, "wechat_stream_v1", stream),
        patch.object(
            db._wechat_native,
            "derive_password",
            wrap(db._wechat_native.derive_password, "kdf_s"),
        ),
        patch.object(
            db,
            "_wechat_page_authenticated",
            wrap(db._wechat_page_authenticated, "page1_auth_s"),
        ),
    ):
        start = time.perf_counter()
        if not db._decrypt_db_v4_snapshot(path, key, out):
            raise RuntimeError("shard decryption failed")
        stats["shard_wall_s"] = time.perf_counter() - start
    stats.update(zip(("read_s", "batch_crypto_wall_s", "write_s"), (v / 1e9 for v in counters)))
    stats["peak_rss_mib"] = bench.vm_hwm_mb()
    return stats


def sample(fixture, kind, out):
    paths, manifest = bench.resolve_fixture_shards(fixture)
    key = bytes.fromhex(manifest["key_hex"])
    if not db._wechat_native.backend():
        raise RuntimeError("bench native library required")
    if kind == "shard":
        path = max(paths, key=lambda p: p.stat().st_size)
        runs = [
            shard_cost(path, key, out / "plain.db", mode) for mode in ("cold", "verified_key_hit")
        ]
        return {"shard": path.name, "runs": runs}
    if kind == "pipe_shard":
        path = max(paths, key=lambda p: p.stat().st_size)
        with pipe_enabled():
            return bench.run_variant("rust", [path], out, key, 1)
    contexts = {
        "reader": scalar_wal,
        "batch_reader": batch_wal,
        "pipe_reader": pipe_enabled,
    }
    with contexts[kind]():
        result = bench.run_pipeline("end_to_end_reader", paths, fixture, manifest, out, key)
    if not result["ok"]:
        raise RuntimeError("reader failed")
    return result


def verify(paths, key, work, candidate):
    hashes = {}
    for name, context in (
        ("python", patch.object(db._wechat_native, "backend", lambda: None)),
        ("rust", scalar_wal()),
        ("candidate", candidate()),
    ):
        with context:
            mode = "production" if name == "python" else "rust"
            if not bench.run_variant(mode, paths, work, key, 1)["ok"]:
                raise RuntimeError(f"{name} verification decrypt failed")
            ok, message = bench._verify_decrypted_sqlite(work, paths)
            if not ok:
                raise RuntimeError(message)
            for i, path in enumerate(paths):
                digest = bench._sha256_file(work / f"plain-{i:02d}-{path.name}")
                if hashes.setdefault(path.name, digest) != digest:
                    raise ValueError(f"{name}: {path.name} digest mismatch")
    return hashes


def child(fixture, kind, env):
    return json.loads(
        subprocess.check_output(
            [sys.executable, __file__, str(fixture), "--sample", kind],
            env=env,
            text=True,
        ).splitlines()[-1]
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument(
        "--sample", choices=("shard", "pipe_shard", "reader", "pipe_reader", "batch_reader")
    )
    parser.add_argument(
        "--wal-threshold",
        action="store_true",
        help="compare eight paired cold readers per WAL commit target",
    )
    args = parser.parse_args()
    if args.sample:
        with tempfile.TemporaryDirectory() as out:
            print(json.dumps(sample(args.root, args.sample, Path(out))))
        return
    if not args.output:
        parser.error("--output required")
    seed = (
        20261209
        if args.wal_threshold
        else json.loads((args.root / "medium/manifest.json").read_text())["seed"]
    )
    report = {
        "page_cache": "inputs read before timing; no OS cache eviction",
        "application_cache": "fresh process per reader",
        "platform": platform.platform(),
        "seed": seed,
        "rayon_threads": int(os.environ["RAYON_NUM_THREADS"]),
        "reader_workers": db._SHARD_WORKERS,
        "profiles": {},
    }
    with tempfile.TemporaryDirectory(dir=args.root) as temp:
        work = Path(temp)
        targets = (
            {str(n): n for n in (1, 64, 128, 256, 512, 1024, 2048, 4096)}
            if args.wal_threshold
            else None
        )
        wal_matrix(work, seed, targets)
        env = dict(os.environ, TMPDIR=temp)
        for name in targets or ("medium", "large", "none", "short", "high"):
            fixture = (args.root if name in ("medium", "large") else work) / name
            paths, manifest = bench.resolve_fixture_shards(fixture)
            if manifest["seed"] != seed:
                raise ValueError("inconsistent seeds")

            for path in paths:
                for suffix in ("", "-wal", "-shm"):
                    source = Path(str(path) + suffix)
                    if source.exists():
                        with source.open("rb") as handle:
                            while handle.read(4 << 20):
                                pass
            main_profile = name in ("medium", "large")
            candidate = "pipe_reader" if main_profile else "batch_reader"
            result = {kind: [] for kind in ("reader", candidate)}
            for i in range(8 if args.wal_threshold else 3):
                order = ("reader", candidate) if i % 2 == 0 else (candidate, "reader")
                for kind in order:
                    result[kind].append(child(fixture, kind, env))
            if args.wal_threshold:
                gains = [
                    a["elapsed"] - b["elapsed"] for a, b in zip(result["reader"], result[candidate])
                ]
                result["paired_median_gain_s"] = statistics.median(gains)
                result["paired_wins"] = sum(gain > 0 for gain in gains)
            for kind in ("reader", candidate):
                runs = result[kind]
                times = [r["elapsed"] for r in runs]
                result[kind] = {
                    "runs": [
                        {
                            "elapsed": r["elapsed"],
                            "wal_s": r["stages_seconds"]["wal"],
                            "peak_rss_mib": r["peak_rss_mb"],
                            "rows": r["rows_returned"],
                        }
                        for r in runs
                    ]
                    if args.wal_threshold
                    else runs,
                    "median_s": statistics.median(times),
                    "range_s": max(times) - min(times),
                }
            report["profiles"][name] = result
            if main_profile:
                result["largest"] = child(fixture, "shard", env)
                result["largest"]["pipe_cold"] = child(fixture, "pipe_shard", env)
                if not result["largest"]["pipe_cold"]["ok"]:
                    raise RuntimeError("pipelined shard decryption failed")
            else:
                plan = bench._wal.inspect_wal(Path(str(paths[0]) + "-wal"))
                result.update(
                    physical_frames=plan.physical_frames, committed_frames=plan.frames_to_apply
                )
            result["sha256"] = verify(
                paths,
                bytes.fromhex(manifest["key_hex"]),
                work,
                pipe_enabled if main_profile else batch_wal,
            )
            result["quick_check"] = "ok"
            print(name, result["reader"]["median_s"], flush=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
