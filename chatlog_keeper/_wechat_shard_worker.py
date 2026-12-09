"""Short-lived Linux worker for one stable, private WeChat snapshot."""
import sys
from pathlib import Path

from chatlog_keeper.wechat_db import _decrypt_db_v4_snapshot


if __name__ == "__main__":
    snapshot, output = map(Path, sys.argv[1:])
    page_key = sys.stdin.buffer.read(33)
    success = len(page_key) == 32 and _decrypt_db_v4_snapshot(snapshot, page_key, output)
    sys.exit(0 if success else 1)
