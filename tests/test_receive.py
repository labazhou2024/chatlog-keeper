"""Synthetic local stream and CLI tests. Never inspect a user's account."""
from __future__ import annotations

import io
import json
import sys
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from chatlog_keeper import cli, receive, stream_protocol as stream


SCOPE = dict(source="qq", account_id="demo-account", conversation_id="demo-peer",
             conversation_type="direct")
SELECT = ["--source", "qq", "--account-id", "demo-account", "--conversation-id", "demo-peer",
          "--conversation-type", "direct"]
ONCE = ["receive", "--once", "--since", "100", "--until", "102"]
WATCH = ["watch", "--since", "100", "--overlap", "3", "--max-polls", "1"]


def _row(n, ts=100, **values):
    result = dict(SCOPE, ts=ts, content="合成消息\n第二行", source_offset=f"qq_db:demo-peer:direct:{n}")
    del result["source"]
    result.update(values)
    return result


def _produce(writer, records, *, more=False, count=None):
    writer.emit("ready", source="qq", scope_count=1, page_size=stream.DEFAULT_PAGE_SIZE)
    writer.emit("scope_begin", scope_index=0)
    for record in records:
        writer.emit("record", scope_index=0, record=record)
    n = len(records) if count is None else count
    writer.emit("checkpoint", scope_index=0, page_index=0, has_more=more, cursor=None, record_count=n)
    writer.emit("scope_end", scope_index=0, page_count=1, record_count=n)
    writer.emit("complete", scope_count=1, page_count=1, record_count=n)


@pytest.fixture
def call(monkeypatch, capsys):
    def unexpected(*args, **kwargs):
        pytest.fail("attempted to access a real reader, client, helper or network")

    monkeypatch.setattr(cli, "_message_stream_reader", unexpected)
    monkeypatch.setattr(cli, "scavenge_private_temp_dirs", unexpected)
    monkeypatch.setattr("socket.socket.connect", unexpected)
    monkeypatch.setattr("subprocess.Popen", unexpected)
    monkeypatch.setattr(receive, "time", SimpleNamespace(time=lambda: 102, sleep=unexpected))

    def run(args, *, error=None, stdin=b""):
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(stdin), encoding="utf-8"))
        code = cli.main(args)
        captured = capsys.readouterr()
        if error:
            assert code == (130 if error == "cancelled" else 1)
            assert json.loads(captured.err) == {"event": "error", "code": error}
            assert not captured.out
        else:
            assert code == 0
            assert not captured.err
        return [json.loads(line) for line in captured.out.splitlines()]

    return run


def test_qq_actual_producer_two_pages_same_second(call, monkeypatch):
    def pages(since_ts, until_ts, **kw):
        assert (since_ts, until_ts) == (100, 102)
        assert kw["recover_unreadable_rows"] and kw["conversation_type"] == "direct"
        cursor = SimpleNamespace(since_ts=since_ts, until_ts=until_ts, msg_time=100,
                                 table_rank=0, rowid=1)
        yield SimpleNamespace(records=[_row(1)], has_more=True, cursor_after=cursor)
        yield SimpleNamespace(records=[_row(2), _row(3, 102)], has_more=False, cursor_after=None)

    monkeypatch.setattr(cli, "_message_stream_reader",
                        lambda *a, **kw: SimpleNamespace(iter_message_dict_pages=pages))
    results = call(ONCE + SELECT)
    assert len({item["event_id"] for item in results[:-1]}) == 3
    assert all(item["direction"] == "unknown" for item in results[:-1])
    assert results[0]["record"]["content"] == "合成消息\n第二行"
    assert results[-1] == {"event": "window_end", "coverage": "local_only", "records": 3,
                           "source": "qq", "emitted": 3, "since": 100, "until": 102, "observed_at": 102}


def test_wechat_actual_producer_inclusive_start_and_fallback_multiplicity(call, monkeypatch, tmp_path):
    scope = dict(SCOPE, source="wechat", conversation_id="demo@chatroom", conversation_type="group")
    path = tmp_path / "scope.json"
    path.write_text(json.dumps(scope), encoding="utf-8-sig")

    def page(**kw):
        assert (kw["since_ts"], kw["until_ts"]) == (99, 102)
        message = SimpleNamespace(chat_name="demo@chatroom", sender="demo-account",
                                  timestamp=datetime.fromtimestamp(100, timezone.utc),
                                  content="same", msg_type=1)
        return SimpleNamespace(messages=[message, message], has_more=False, next_cursor=None)

    monkeypatch.setattr(cli, "_message_stream_reader",
                        lambda *a, **kw: SimpleNamespace(read_conversation_page=page))
    first, second, result = call(ONCE + ["--request-file", str(path)])
    assert first["event_id"] != second["event_id"]
    assert first["record"]["is_self"] and first["direction"] == "unknown"
    assert result["emitted"] == 2
    replay = call(ONCE + ["--request-file", "-"], stdin=path.read_bytes())
    assert replay == [first, second, result]


@pytest.mark.parametrize("source", ["wechat", "qq"])
def test_explicit_root_reaches_the_reader_and_binds_resume(call, monkeypatch, tmp_path, source):
    folder = tmp_path / "synthetic-store"
    folder.mkdir()
    state = tmp_path / "resume.json"
    args = SELECT.copy()
    args[1] = source
    roots = []

    def reader(platform, *, data_root, account_id):
        assert platform == source and account_id == SCOPE["account_id"]
        roots.append(data_root)
        page = SimpleNamespace(messages=[], has_more=False, next_cursor=None,
                               records=[], cursor_after=None)
        return SimpleNamespace(read_conversation_page=lambda **kw: page,
                               iter_message_dict_pages=lambda since_ts, until_ts, **kw: iter([page]))

    monkeypatch.setattr(cli, "_message_stream_reader", reader)
    selected = ["--data-root", str(folder)]
    assert call(ONCE + args + selected)[-1]["records"] == 0
    watch = WATCH + args + ["--state", str(state)]
    assert call(watch + selected)[-1]["records"] == 0
    original = state.read_bytes()
    assert b"synthetic-store" not in original
    call(watch, error="invalid_state")
    call(watch + ["--data-root", str(tmp_path)], error="invalid_state")
    assert state.read_bytes() == original and roots == [str(folder)] * 2


def test_invalid_root_never_falls_back_to_default(call, tmp_path):
    state = tmp_path / "resume.json"
    request = WATCH + SELECT + ["--state", str(state)]
    for path in (str(tmp_path / "missing"), "//host/share", ".."):
        call(request + ["--data-root", path], error="invalid_data_root")
    call(request + ["--data-root", str(tmp_path)] * 2, error="invalid_request")
    assert not state.exists() and not state.with_suffix(".json.lock").exists()


def test_watch_overlap_late_rows_repeated_offsets_changes_and_restart(call, monkeypatch, tmp_path):
    state = tmp_path / "private.json"
    watched = WATCH[:-1] + ["2", "--state", str(state)]
    windows = []
    rows = [[_row(1), _row(2, 102)], [_row(1), _row(3, 101), _row(2, 102), _row(4, 104)],
            [_row(2, 102), _row(4, 104), _row(2, 102, content="changed")]]

    def observe(request, writer, _token):
        windows.append((request.since_ts, request.until_ts))
        _produce(writer, rows.pop(0))

    monkeypatch.setattr(cli, "run_local_message_stream", observe)
    monkeypatch.setattr(receive.time, "sleep", lambda _: setattr(receive.time, "time", lambda: 104))
    result = call(watched + SELECT)
    assert [item["emitted"] for item in result if item["event"] == "window_end"] == [2, 2]
    assert windows == [(100, 102), (100, 104)]
    raw = state.read_text(encoding="utf-8")
    assert "demo" not in raw and "合成" not in raw and "qq_db" not in raw
    assert len(json.loads(raw)["seen"]) == 2
    assert call(WATCH + ["--state", str(state)] + SELECT)[-1]["emitted"] == 1
    assert windows[-1] == (102, 104)


@pytest.mark.parametrize("change", [["--account-id", "other"], ["--conversation-id", "other"],
                                    ["--conversation-type", "group"], ["--source", "wechat"],
                                    ["--since", "101"], ["--overlap", "4"]])
def test_state_bound_to_initial_request(call, monkeypatch, tmp_path, change):
    state = tmp_path / "private"
    args = WATCH + SELECT + ["--state", str(state)]
    monkeypatch.setattr(cli, "run_local_message_stream", lambda r, w, t: _produce(w, []))
    assert call(args)[-1]["records"] == 0
    original = state.read_bytes()
    args[args.index(change[0]) + 1] = change[1]
    call(args, error="invalid_state")
    assert state.read_bytes() == original


@pytest.mark.parametrize("error", ["invalid_stream", "incomplete_window", "scope_mismatch",
                                   "unreadable_record", "invalid_record", "source_unavailable",
                                   "cancelled", "read_failed", "broken_pipe", "window_too_large"])
def test_bad_window_does_not_advance_or_disclose(call, monkeypatch, tmp_path, error):
    state = tmp_path / "private"
    args = WATCH + SELECT + ["--state", str(state)]
    monkeypatch.setattr(cli, "run_local_message_stream", lambda r, w, t: _produce(w, [_row(1)]))
    call(args)
    saved = state.read_bytes()
    monkeypatch.setattr(receive.time, "time", lambda: 103)

    def fail(request, writer, token):
        row = _row(2, 103)
        if error == "invalid_stream":
            return _produce(writer, [row], count=0)
        if error == "incomplete_window":
            return
        if error == "scope_mismatch":
            row["conversation_type"] = "group"
        if error == "unreadable_record":
            row["decode_status"] = "unreadable"
        if error == "invalid_record":
            row["ts"] = 104
        if error == "source_unavailable":
            writer.emit_payload(stream.error_frame("source_unavailable"))
        if error == "cancelled":
            token.cancel()
        if error == "read_failed":
            raise RuntimeError("demo-account private path")
        if error == "window_too_large":
            monkeypatch.setattr(receive, "MAX_BYTES", 1)
        if error == "broken_pipe":
            def broken(_):
                raise BrokenPipeError("demo-account private path")
            monkeypatch.setattr(receive, "_write", broken)
        _produce(writer, [row])

    monkeypatch.setattr(cli, "run_local_message_stream", fail)
    call(args, error=error)
    assert state.read_bytes() == saved


def test_corrupt_or_busy_state_refused_before_read(call, tmp_path):
    path = tmp_path / "private"
    path.write_bytes(b"unrelated")
    args = WATCH + SELECT + ["--state", str(path)]
    with receive._exclusive(path):
        call(args, error="state_busy")
    call(args, error="invalid_state")
    assert path.read_bytes() == b"unrelated"


@pytest.mark.parametrize("args", [SELECT + ["--since", "200"], SELECT + ["--source", "wechat"],
                                  SELECT + ["--request-file", "-"], [], ["--request-file", "-"],
                                  ["--request-file", "demo-path"], ["--account-id", "unknown"]])
def test_malformed_requests_do_not_trigger_reader(call, args):
    call(ONCE + args, error="invalid_request", stdin=b'{"source":"qq","source":"wechat"}')


def test_observe_interrupt_unwinds_and_preserves_last_complete_state(call, monkeypatch, tmp_path, capsys):
    state = tmp_path / "watch"

    def stop(_):
        raise KeyboardInterrupt

    monkeypatch.setattr(receive.time, "sleep", stop)
    monkeypatch.setattr(cli, "run_local_message_stream", lambda r, w, t: _produce(w, [_row(1)]))
    assert cli.main(WATCH[:-2] + SELECT + ["--state", str(state)]) == 130
    captured = capsys.readouterr()
    assert json.loads(captured.err)["code"] == "cancelled"
    assert json.loads(captured.out.splitlines()[-1])["emitted"] == 1
    assert call(WATCH + SELECT + ["--state", str(state)])[-1]["emitted"] == 0


def test_does_not_overwrite_file_created_during_poll(call, tmp_path, monkeypatch, capsys):
    state = tmp_path / "watch"

    def observed(_request, writer, _token):
        state.write_bytes(b"unrelated")
        _produce(writer, [])

    monkeypatch.setattr(cli, "run_local_message_stream", observed)
    assert cli.main(WATCH + SELECT + ["--state", str(state)]) == 1
    assert json.loads(capsys.readouterr().err)["code"] == "invalid_state"
    assert state.read_bytes() == b"unrelated"
    assert not list(tmp_path.glob(".watch-*"))


def test_limits_and_clock_regression(call, monkeypatch):
    call(WATCH + SELECT + ["--interval", "0"], error="invalid_request")
    call(WATCH + SELECT + ["--interval", "3601"], error="invalid_request")
    call(["receive", "--since", "103", "--until", "102"] + SELECT, error="invalid_window")
    monkeypatch.setattr(cli, "run_local_message_stream", lambda r, w, t: _produce(w, [_row(1), _row(2)]))
    monkeypatch.setattr(receive, "MAX_RECORDS", 1)
    call(ONCE + SELECT, error="window_too_large")
    monkeypatch.setattr(stream, "MAX_FRAME_BYTES", 1)
    call(ONCE + SELECT, error="frame_too_large")


@pytest.mark.parametrize("command", ["receive", "watch", "inbox"])
def test_cli_syntax_does_not_echo_unknown_values(command, capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main([command, "--unknown", "do-not-log-this"])
    assert exc.value.code == 2
    assert capsys.readouterr().err == '{"event":"error","code":"invalid_arguments"}\n'
