"""Only synthetic directories and marker files, never client or database data."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from chatlog_keeper import locate


@pytest.fixture
def folder(tmp_path):
    base = tmp_path.resolve() / "private-scope"
    base.mkdir()
    return base


def _run(folder, source="wechat", extra=()):
    parser = argparse.ArgumentParser()
    locate.add_parser(parser.add_subparsers(dest="cmd", required=True))
    args = parser.parse_args(["locate", "--source", source, "--within", str(folder), *extra])
    result = locate.run(args)
    text = json.dumps(result)
    assert "private-scope" not in text
    assert "wxid_synthetic" not in text
    return result


def _marker(path, data=b"fixture"):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def _wechat(root, name="message_0.db", data=b"fixture"):
    return _marker(root / "wxid_synthetic" / "db_storage" / "message" / name, data)


def test_multiple_roots_are_relative_and_never_selected(folder, monkeypatch):
    _wechat(folder / "b" / "xwechat_files")
    _wechat(folder / "b" / "xwechat_files", "message_1.db")
    _wechat(folder / "a" / "xwechat_files")
    _marker(folder / "12345" / "nt_db" / "nt_msg.db")

    def fail(*a, **kw):
        pytest.fail("locator must not read file contents, launch helpers or use the network")

    monkeypatch.setattr(Path, "open", fail)
    monkeypatch.setattr("builtins.open", fail)
    monkeypatch.setattr("subprocess.Popen", fail)
    monkeypatch.setattr("socket.socket.connect", fail)
    result = _run(folder)
    assert set(result) == {"source", "candidates", "directories_checked"}
    assert result["candidates"] == ["a/xwechat_files", "b/xwechat_files"]
    assert _run(folder / "a" / "xwechat_files")["candidates"] == ["."]
    assert _run(folder / "b" / "xwechat_files" / "wxid_synthetic") == {"error": "not_found"}
    assert _run(folder, "qq")["candidates"] == ["."]


@pytest.mark.parametrize("name", ["message_fts.db", "message_media.db", "message_0.db-wal", "other.db"])
def test_reject_unrelated_empty_or_directory_markers(folder, name):
    root = folder / "xwechat_files"
    _wechat(root, name)
    _wechat(root, "message_2.db", data=b"")
    _wechat(folder / "other")
    (root / "wxid_synthetic" / "db_storage" / "message" / "message_3.db").mkdir()
    assert _run(folder) == {"error": "not_found"}


def test_qq_accounts_share_one_root_and_cannot_escape_selection(folder):
    root = folder / "moved"
    _marker(root / "12345" / "nt_qq" / "nt_db" / "nt_msg.db")
    _marker(root / "67890" / "nt_db" / "nt_msg.db")
    assert _run(folder, "qq")["candidates"] == ["moved"]
    assert _run(root / "12345", "qq") == {"error": "not_found"}
    assert _run(root / "67890", "qq") == {"error": "not_found"}


def test_opaque_account_names_follow_platform_support(folder, monkeypatch):
    _marker(folder / "nt_qq_fixture" / "nt_db" / "nt_msg.db")
    for platform in ("linux", "darwin", "win32"):
        monkeypatch.setattr(locate, "sys", SimpleNamespace(platform=platform))
        result = _run(folder, "qq")
        if platform == "win32":
            assert result == {"error": "not_found"}
        else:
            assert result["candidates"] == ["."]


def test_candidate_depth_is_inclusive_but_cannot_expand_without_bound(folder):
    deep = folder.joinpath(*(["layer"] * (locate.MAX_DEPTH - 1)))
    _wechat(deep / "xwechat_files")
    _wechat(deep / "too-deep" / "xwechat_files")
    _marker(deep / "last" / "12345" / "nt_qq" / "nt_db" / "nt_msg.db")
    _marker(deep / "too-deep" / "last" / "12345" / "nt_db" / "nt_msg.db")
    assert _run(folder)["candidates"] == [(deep / "xwechat_files").relative_to(folder).as_posix()]
    assert _run(folder, "qq")["candidates"] == [(deep / "last").relative_to(folder).as_posix()]


@pytest.mark.parametrize("limit", ["MAX_ENTRIES", "MAX_DIRECTORIES", "MAX_SECONDS"])
def test_limits_do_not_publish_partial_candidates(folder, monkeypatch, limit):
    _wechat(folder / "xwechat_files")
    monkeypatch.setattr(locate, limit, 0)
    assert _run(folder) == {"error": "limit_exceeded"}


def test_unreadable_subtree_fails_without_private_paths(folder, monkeypatch):
    _wechat(folder / "xwechat_files")
    blocked = folder / "denied"
    blocked.mkdir()
    original = locate._opened

    def guarded(path, *args):
        if path == blocked:
            raise PermissionError("private-scope")
        return original(path, *args)

    monkeypatch.setattr(locate, "_opened", guarded)
    assert _run(folder) == {"error": "incomplete_search"}


@pytest.mark.parametrize("path", ["//invalid.example/share", r"\\invalid.example\share",
                                  r"\\?\C:\fake", r"\\.\fake", "", "..", "smb://invalid.example/share"])
def test_unsafe_syntax_rejected_before_querying_folder(folder, monkeypatch, path):
    monkeypatch.setattr(locate, "_local_volume", lambda *_: pytest.fail("volume lookup"))
    monkeypatch.setattr(locate, "_check_chain", lambda *_: pytest.fail("metadata lookup"))
    assert _run(path) == {"error": "invalid_within"}


def test_no_full_volume_missing_root_or_duplicate_parameters(folder, monkeypatch):
    assert _run(folder.anchor) == {"error": "invalid_within"}
    assert _run(folder / "missing") == {"error": "invalid_within"}
    assert _run(folder, extra=["--within", str(folder)]) == {"error": "invalid_request"}
    assert _run(folder, extra=["--source", "qq"]) == {"error": "invalid_request"}
    assert _run(folder, source="invalid") == {"error": "invalid_request"}
    monkeypatch.setattr(locate, "_local_volume", lambda _: False)
    assert _run(folder) == {"error": "invalid_within"}


def test_reparse_point_never_followed_at_root_parent_or_below(folder, monkeypatch):
    inside = folder / "link"
    _wechat(inside / "xwechat_files")
    original = locate._link
    target = inside.lstat()

    def metadata(info):
        if os.path.samestat(info, target):
            info = SimpleNamespace(st_mode=info.st_mode, st_file_attributes=0x0400)
        return original(info)

    monkeypatch.setattr(locate, "_link", metadata)
    assert _run(inside) == {"error": "invalid_within"}
    assert _run(inside / "xwechat_files") == {"error": "invalid_within"}
    assert _run(folder) == {"error": "not_found"}


@pytest.mark.skipif(os.name == "nt", reason="link creation on Windows may require special privileges")
def test_posix_links_to_synthetic_sibling_are_ignored(folder):
    sibling = folder.parent / "sibling"
    _wechat(sibling / "xwechat_files")
    (folder / "link").symlink_to(sibling, target_is_directory=True)
    marker = _wechat(folder / "xwechat_files", "message_fts.db")
    (marker.parent / "message_0.db").symlink_to(marker)
    assert _run(folder) == {"error": "not_found"}
    assert _run(folder / "link") == {"error": "invalid_within"}


def test_local_directory_only_checks_path_components(folder, monkeypatch):
    monkeypatch.setattr(locate.os, "scandir", lambda *_: pytest.fail("unexpected directory listing"))
    assert locate.local_directory(str(folder)) == folder
    for value in (None, "", str(folder / "missing"), str(folder / ".."), str(folder.anchor)):
        with pytest.raises(ValueError, match="^invalid_within$"):
            locate.local_directory(value)


def test_cli_returns_metadata_only_and_does_not_probe(folder, capsys, monkeypatch):
    from chatlog_keeper import cli

    def unexpected(*args, **kwargs):
        pytest.fail("locate touched runtime state or a client reader")

    monkeypatch.setattr(cli, "scavenge_private_temp_dirs", unexpected)
    monkeypatch.setattr(cli.wechat_db, "find_weixin_data_root", unexpected)
    monkeypatch.setattr(cli.qq_db, "find_qq_data_root", unexpected)
    monkeypatch.setattr(cli.wechat_db, "WeChatDBReader", unexpected)
    monkeypatch.setattr(cli.qq_db, "QQDBReader", unexpected)
    args = ["locate", "--within", str(folder), "--source", "wechat"]
    assert cli.main(args) == 1
    assert json.loads(capsys.readouterr().out) == {"error": "not_found"}
    _wechat(folder / "xwechat_files")
    assert cli.main(args) == 0
    captured = capsys.readouterr()
    assert not captured.err
    assert json.loads(captured.out)["candidates"] == ["xwechat_files"]
    with pytest.raises(SystemExit) as exc:
        cli.main(args + ["--unexpected", "private-scope"])
    assert exc.value.code == 2
    assert json.loads(capsys.readouterr().err)["code"] == "invalid_arguments"
