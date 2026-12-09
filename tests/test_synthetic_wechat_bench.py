import json
import subprocess
import sys
from pathlib import Path

import pytest


@pytest.mark.skipif(sys.platform != "linux", reason="Linux pipeline and RSS benchmark")
def test_pipeline_report(tmp_path):
    report_path = tmp_path / "benchmark.json"
    modes = ("snapshot_only", "decrypt_with_snapshot", "end_to_end_reader")
    subprocess.run(
        [
            sys.executable, str(Path(__file__).resolve().parents[1] / "bench/synthetic_wechat_bench.py"),
            "--sizes", "1", "--workers", "1", "--repeat", "1",
            "--variants", ",".join(modes), "--json-out", str(report_path),
        ],
        check=True,
    )
    report = json.loads(report_path.read_text())
    assert report["baseline"] == "decrypt_with_snapshot"
    for mode in modes:
        run, = report["results"][mode]["runs"]
        stages = run["stages_seconds"]
        assert run["peak_rss_mb"] > 0
        assert 0 < stages["snapshot"] <= sum(stages.values()) <= run["elapsed"]
        if mode != "snapshot_only":
            assert min(stages[key] for key in ("kdf", "decrypt", "wal")) > 0
        if mode == "end_to_end_reader":
            assert stages["initialize"] > 0
            assert stages["query"] > 0
            assert 0 < run["rows_returned"] <= 500


@pytest.mark.skipif(sys.platform != "linux", reason="Linux procfs RSS")
def test_tree_rss_includes_live_worker():
    import os
    from bench.synthetic_wechat_bench import _tree_rss_bytes

    # Keep the worker resident and blocked while both measurements are taken.
    worker_code = "data = bytearray(32 * 1024**2); print('ready', flush=True); input()"
    with subprocess.Popen(
        [sys.executable, "-c", worker_code],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    ) as worker:
        try:
            assert worker.stdout.readline().strip() == "ready"
            parent_pages = int(Path("/proc/self/statm").read_text().split()[1])
            parent_bytes = parent_pages * os.sysconf("SC_PAGE_SIZE")
            assert _tree_rss_bytes(os.getpid()) >= parent_bytes + 32 * 1024**2
        finally:
            worker.communicate(input="\n")
