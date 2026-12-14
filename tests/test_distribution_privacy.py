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
    "C:" + "\\Users\\" + "一例\\data",
    "/home" + "/example-person/project",
    "-----BEGIN " + "PRIVATE KEY-----",
    "github_" + "pat_" + "z" * 30,
    "sk-" + "proj-" + "z" * 40,
])
@pytest.mark.parametrize("encoding,prefix", [
    ("utf-8", b""), ("utf-16le", b""), ("utf-16le", b"!"),
    ("utf-16be", b""), ("utf-16be", b"!"),
])
def test_detects_sensitive_markers_without_echo(tmp_path, capsys, item, encoding, prefix):
    sample = tmp_path / "binary"
    sample.write_bytes(prefix + item.encode(encoding))
    assert main([str(tmp_path)]) == 1
    captured = capsys.readouterr()
    assert captured.out == "" and item not in captured.err and str(tmp_path) not in captured.err


@pytest.mark.parametrize("encoding", ["utf-16le", "utf-16be"])
def test_adjacent_utf16_records_do_not_form_a_private_token(tmp_path, encoding):
    sample = tmp_path / "binary"
    pieces = ("sk-", "v" * 40)
    sample.write_bytes(("\x00".join(pieces)).encode(encoding))
    assert main([str(sample)]) == 0
    sample.write_bytes(("".join(pieces)).encode(encoding))
    assert main([str(sample)]) == 1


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

    windows = workflow.split("  build-windows:\n", 1)[1].split("  publish-release:\n", 1)[0]
    assert "ref: ${{ needs.release-ref-gate.outputs.release_commit }}" in windows
    assert "ref: ${{ github.workflow_sha }}" in windows
    assert "path: .distribution-policy" in windows
    assert "check_distribution.py dist_exe dist_macos dist_linux dist_source dist_metadata" in windows
