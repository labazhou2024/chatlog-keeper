"""Do not place literal, matching private-looking samples in the release tree."""
import io
import runpy
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
main = runpy.run_path(str(ROOT / "packaging" / "check_distribution.py"))["main"]


@pytest.mark.parametrize("item", [
    "ghp_" + "z" * 30, "example@" + "gmail.com",
    "C:" + "\\Users\\" + "example-person\\data",
    "/home" + "/example-person/project",
    "-----BEGIN " + "PRIVATE KEY-----",
])
@pytest.mark.parametrize("encoding", ["utf-8", "utf-16le"])
def test_detects_sensitive_markers_without_echo(tmp_path, capsys, item, encoding):
    sample = tmp_path / "binary"
    sample.write_bytes(item.encode(encoding))
    assert main([str(tmp_path)]) == 1
    captured = capsys.readouterr()
    assert captured.out == "" and item not in captured.err and str(tmp_path) not in captured.err


@pytest.mark.parametrize("name,code", [
    ("project/example.py", 0), ("project/test_messages.json", 1),
    ("project/chat.context.json", 1), ("project/read.window.ndjson", 1),
    ("project/read.window.jsonl", 1),
    ("project/user.watch.json", 1), ("project/profile.key", 1), ("../other", 1),
])
def test_tar_members_are_inspected_without_extracting(tmp_path, name, code):
    file = tmp_path / "sample.tar.gz"
    with tarfile.open(file, "w:gz") as archive:
        entry = tarfile.TarInfo(name)
        entry.size = 2
        archive.addfile(entry, io.BytesIO(b"ok"))
    assert main([str(file)]) == code
    assert list(tmp_path.iterdir()) == [file]


def test_upload_steps_run_privacy_check_first():
    workflow = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
    assert "--generate-notes" not in workflow
    for platform, upload in (("macos", "macOS"), ("linux", "Linux"), ("windows", "the complete")):
        job = workflow.split("  build-" + platform + ":\n", 1)[1]
        assert job.index("check_distribution.py") < job.index("- name: Upload " + upload)
