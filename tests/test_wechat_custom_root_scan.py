"""Bounded fallback discovery for a relocated ``xwechat_files`` folder."""

import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from chatlog_keeper import wechat_db
from chatlog_keeper.core import _paths


def _os_proxy(platform_name, scandir=None):
    return SimpleNamespace(
        name=platform_name,
        scandir=scandir if scandir is not None else os.scandir,
    )


@pytest.fixture
def scan_root(tmp_path, monkeypatch):
    drive = tmp_path / "fake-drive"
    drive.mkdir()
    monkeypatch.setattr(_paths, "os", _os_proxy("nt"))
    monkeypatch.setattr(_paths, "all_drive_roots", lambda: [drive])
    return drive


def test_scan_finds_relocated_store_at_shallow_custom_path(scan_root):
    store = scan_root / "backup-资料" / "xwechat_files"
    (store / "wxid_synthetic_account").mkdir(parents=True)

    assert _paths.scan_for_wechat_data_root() == store


def test_scan_skips_system_and_dependency_trees(scan_root, monkeypatch):
    for skipped in ("Windows", "Program Files", "node_modules", ".hidden"):
        (scan_root / skipped).mkdir()
    store = scan_root / "custom" / "xwechat_files"
    (store / "wxid_synthetic_account").mkdir(parents=True)
    visited = []
    real_scandir = os.scandir

    def tracked_scandir(path):
        visited.append(Path(path).name.lower())
        return real_scandir(path)

    monkeypatch.setattr(_paths, "os", _os_proxy("nt", tracked_scandir))

    assert _paths.scan_for_wechat_data_root() == store
    assert not {"windows", "program files", "node_modules", ".hidden"} & set(visited)


def test_scan_ignores_empty_match_and_keeps_searching(scan_root):
    (scan_root / "empty" / "xwechat_files").mkdir(parents=True)
    store = scan_root / "real" / "xwechat_files"
    (store / "wxid_synthetic_account").mkdir(parents=True)

    assert _paths.scan_for_wechat_data_root() == store


def test_scan_does_not_descend_past_depth_budget(scan_root):
    store = scan_root / "a" / "b" / "c" / "d" / "e" / "xwechat_files"
    (store / "wxid_synthetic_account").mkdir(parents=True)

    assert _paths.scan_for_wechat_data_root() is None


def test_scan_stops_at_directory_budget(scan_root, monkeypatch):
    store = scan_root / "nested" / "xwechat_files"
    (store / "wxid_synthetic_account").mkdir(parents=True)
    monkeypatch.setattr(_paths, "_SCAN_MAX_DIRS", 1)

    assert _paths.scan_for_wechat_data_root() is None


def test_scan_survives_unreadable_directory(scan_root, monkeypatch):
    blocked = scan_root / "blocked"
    blocked.mkdir()
    store = scan_root / "xwechat_files"
    (store / "wxid_synthetic_account").mkdir(parents=True)
    real_scandir = os.scandir

    def refusing_scandir(path):
        if Path(path) == blocked:
            raise PermissionError("synthetic denial")
        return real_scandir(path)

    monkeypatch.setattr(_paths, "os", _os_proxy("nt", refusing_scandir))

    assert _paths.scan_for_wechat_data_root() == store


def test_scan_is_noop_off_windows(tmp_path, monkeypatch):
    store = tmp_path / "xwechat_files"
    (store / "wxid_synthetic_account").mkdir(parents=True)
    monkeypatch.setattr(_paths, "os", _os_proxy("posix"))

    def unexpected():
        pytest.fail("no drive scan must happen off Windows")

    monkeypatch.setattr(_paths, "all_drive_roots", unexpected)
    assert _paths.scan_for_wechat_data_root() is None


@pytest.fixture
def win32_discovery(tmp_path, monkeypatch):
    monkeypatch.setattr(wechat_db.sys, "platform", "win32")
    monkeypatch.delenv("CHATLOG_WECHAT_DATA_ROOT", raising=False)
    monkeypatch.delenv("APPDATA", raising=False)
    monkeypatch.setattr(_paths, "all_drive_roots", lambda: [])
    monkeypatch.setattr(_paths, "candidate_documents_roots", lambda: [])
    return tmp_path


def test_data_root_falls_back_to_scan(win32_discovery, monkeypatch):
    scanned = win32_discovery / "relocated" / "xwechat_files"
    scanned.mkdir(parents=True)
    monkeypatch.setattr(_paths, "scan_for_wechat_data_root", lambda: scanned)

    assert wechat_db.find_weixin_data_root() == scanned


def test_explicit_environment_override_wins_over_scan(win32_discovery, monkeypatch):
    explicit = win32_discovery / "explicit"
    explicit.mkdir()
    monkeypatch.setenv("CHATLOG_WECHAT_DATA_ROOT", str(explicit))

    def unexpected():
        pytest.fail("scan must not run when the environment overrides the root")

    monkeypatch.setattr(_paths, "scan_for_wechat_data_root", unexpected)
    assert wechat_db.find_weixin_data_root() == explicit


def test_configured_store_wins_over_scan(win32_discovery, monkeypatch):
    configured = win32_discovery / "configured" / "xwechat_files"
    configured.mkdir(parents=True)
    monkeypatch.setattr(
        wechat_db, "_configured_windows_data_root", lambda: configured
    )

    def unexpected():
        pytest.fail("scan must not run when WeChat config already resolves the root")

    monkeypatch.setattr(_paths, "scan_for_wechat_data_root", unexpected)
    assert wechat_db.find_weixin_data_root() == configured


def test_existing_standard_candidate_wins_over_scan(win32_discovery, monkeypatch):
    fallback = win32_discovery / "documents" / "xwechat_files"
    fallback.mkdir(parents=True)
    monkeypatch.setattr(
        _paths, "candidate_documents_roots", lambda: [fallback.parent]
    )

    def unexpected():
        pytest.fail("scan must not run when a standard candidate already exists")

    monkeypatch.setattr(_paths, "scan_for_wechat_data_root", unexpected)
    assert wechat_db.find_weixin_data_root() == fallback


def test_non_windows_discovery_never_scans(win32_discovery, monkeypatch):
    from chatlog_keeper.core import _macos

    monkeypatch.setattr(wechat_db.sys, "platform", "darwin")
    monkeypatch.setattr(_macos, "wechat_data_roots", lambda: [])

    def unexpected():
        pytest.fail("scan must not run off Windows")

    monkeypatch.setattr(_paths, "scan_for_wechat_data_root", unexpected)
    assert wechat_db.find_weixin_data_root() is None
