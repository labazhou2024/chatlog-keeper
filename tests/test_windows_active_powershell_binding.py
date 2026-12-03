"""Synthetic regression tests for Windows active-key PowerShell parameter binding.

No WeChat/QQ installation, real database, key, or process launch is touched.
On Windows, real PowerShell executes synthetic ``.ps1`` scripts that declare
the exact ``param(...)`` blocks of the bundled debugger scripts and only echo
their bound values.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from chatlog_keeper import active_key as ak


_WECHAT_PARAM_BLOCK = """\
[CmdletBinding()]
param(
    [Parameter()] [string]$WeixinDllPath,
    [Parameter()] [string]$DbPath,
    [Parameter()] [switch]$NoDebugForKey,
    [Parameter()] [bool]$KillExisting = $true,
    [Parameter()] [switch]$RequireClosedClient,
    [Parameter()] [ValidateRange(1, 3600)] [int]$TimeoutSeconds = 600
)
"""

_QQ_PARAM_BLOCK = """\
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [string]$WrapperNodePath,

    [Parameter()]
    [switch]$NoDebugForKey,

    [Parameter()]
    [bool]$KillExisting = $true,

    [Parameter()]
    [switch]$RequireClosedClient,

    [Parameter()]
    [ValidateRange(1, 3600)]
    [int]$TimeoutSeconds = 600
)
"""


def _extract_embedded_args_payload(bootstrap: str) -> object:
    match = re.search(r"FromBase64String\('([A-Za-z0-9+/=]+)'\)", bootstrap)
    assert match is not None
    raw = base64.b64decode(match.group(1)).decode("utf-8")
    return json.loads(raw)


def _run_bootstrap_on_windows(
    *,
    tmp_path: Path,
    script_body: str,
    args: list[str],
    tamper_digest: bool = False,
) -> str:
    if sys.platform != "win32":
        pytest.skip("Windows PowerShell is required to verify runtime parameter binding")
    powershell = shutil.which("powershell") or shutil.which("pwsh")
    if powershell is None:
        pytest.skip("PowerShell is unavailable")

    script = tmp_path / "synthetic_target.ps1"
    script_bytes = script_body.encode("utf-8-sig")
    script.write_bytes(script_bytes)
    digest = hashlib.sha256(script_bytes).hexdigest()
    if tamper_digest:
        digest = "0" * 64
    out_path = tmp_path / "transcript.txt"

    bootstrap = ak._active_bootstrap(
        script=script,
        script_digest=digest,
        args=args,
        out_path=out_path,
    )
    encoded = base64.b64encode(bootstrap.encode("utf-16le")).decode("ascii")
    subprocess.run(
        [
            powershell,
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-EncodedCommand",
            encoded,
        ],
        capture_output=True,
        timeout=30,
        check=False,
    )
    return ak._read_active_transcript(out_path)


def test_bundled_scripts_still_declare_expected_parameters():
    wechat_script = ak.wechat_key_script()
    qq_script = ak.qq_key_script()
    assert wechat_script is not None and qq_script is not None

    wechat_text = wechat_script.read_text(encoding="utf-8-sig")
    for name in (
        "$WeixinDllPath",
        "$DbPath",
        "$NoDebugForKey",
        "$KillExisting",
        "$RequireClosedClient",
        "$TimeoutSeconds",
    ):
        assert name in wechat_text

    qq_text = qq_script.read_text(encoding="utf-8-sig")
    for name in (
        "$WrapperNodePath",
        "$NoDebugForKey",
        "$KillExisting",
        "$RequireClosedClient",
        "$TimeoutSeconds",
    ):
        assert name in qq_text


def test_bootstrap_encodes_named_and_positional_arguments_separately(tmp_path):
    script = ak.wechat_key_script()
    assert script is not None
    digest = ak._verified_script_digest(script)
    assert digest is not None

    bootstrap = ak._active_bootstrap(
        script=script,
        script_digest=digest,
        args=[
            r"C:\synthetic\wrapper.node",
            "-DbPath",
            r"C:\synthetic dir\message_0.db",
            "-TimeoutSeconds",
            "585",
            "-RequireClosedClient",
            "-NoDebugForKey",
        ],
        out_path=tmp_path / "result.txt",
    )

    payload = _extract_embedded_args_payload(bootstrap)
    assert isinstance(payload, dict)
    assert payload == {
        "named": {
            "DbPath": r"C:\synthetic dir\message_0.db",
            "TimeoutSeconds": "585",
            "RequireClosedClient": True,
            "NoDebugForKey": True,
        },
        "positional": [r"C:\synthetic\wrapper.node"],
    }
    assert "& $scriptBlock @scriptArgs" in bootstrap
    assert r"C:\synthetic dir\message_0.db" not in bootstrap


def test_split_powershell_args_handles_switches_edge_values_and_missing_value():
    named, positional = ak._split_powershell_script_args(
        [
            "-NoDebugForKey",
            r"C:\synthetic\wrapper.node",
            "-DbPath",
            "-literal-dash-value.db",
            "-KillExisting",
            "false",
        ]
    )
    assert named == {
        "NoDebugForKey": True,
        "DbPath": "-literal-dash-value.db",
        "KillExisting": False,
    }
    assert positional == [r"C:\synthetic\wrapper.node"]

    named_empty, positional_empty = ak._split_powershell_script_args([])
    assert named_empty == {}
    assert positional_empty == []

    # PowerShell ConvertFrom-Json rejects keys that differ only by case.
    named_dedup, positional_dedup = ak._split_powershell_script_args(
        ["-DbPath", "first.db", "-dbpath", "second.db"]
    )
    assert named_dedup == {"dbpath": "second.db"}
    assert positional_dedup == []

    with pytest.raises(ValueError, match="missing value"):
        ak._split_powershell_script_args(["-DbPath"])


@pytest.mark.parametrize(
    "args, expected_fragments",
    [
        (
            [
                "-DbPath",
                r"C:\synthetic\message_0.db",
                "-TimeoutSeconds",
                "585",
            ],
            [
                r"BOUND_DLL=",
                r"BOUND_DB=C:\synthetic\message_0.db",
                "BOUND_NODBG=False",
                "BOUND_KILL=True",
                "BOUND_REQ=False",
                "BOUND_TIMEOUT=585",
            ],
        ),
        (
            [
                "-WeixinDllPath",
                r"C:\synthetic dir\O'Brien\$literal\Weixin.dll",
                "-DbPath",
                r"C:\合成目录\message_0.db",
                "-TimeoutSeconds",
                "75",
                "-RequireClosedClient",
                "-NoDebugForKey",
            ],
            [
                r"BOUND_DLL=C:\synthetic dir\O'Brien\$literal\Weixin.dll",
                r"BOUND_DB=C:\合成目录\message_0.db",
                "BOUND_NODBG=True",
                "BOUND_KILL=True",
                "BOUND_REQ=True",
                "BOUND_TIMEOUT=75",
            ],
        ),
        (
            [
                "-TimeoutSeconds",
                "45",
                "-NoDebugForKey",
            ],
            [
                "BOUND_DLL=",
                "BOUND_DB=",
                "BOUND_NODBG=True",
                "BOUND_KILL=True",
                "BOUND_REQ=False",
                "BOUND_TIMEOUT=45",
            ],
        ),
        (
            [],
            [
                "BOUND_DLL=",
                "BOUND_DB=",
                "BOUND_NODBG=False",
                "BOUND_KILL=True",
                "BOUND_REQ=False",
                "BOUND_TIMEOUT=600",
            ],
        ),
    ],
)
def test_windows_powershell_binds_wechat_named_parameters(
    tmp_path,
    args,
    expected_fragments,
):
    script_body = (
        _WECHAT_PARAM_BLOCK
        + "Set-StrictMode -Version 2.0\n"
        + "$ErrorActionPreference = 'Stop'\n"
        + 'Write-Host ("BOUND_DLL=" + $WeixinDllPath)\n'
        + 'Write-Host ("BOUND_DB=" + $DbPath)\n'
        + 'Write-Host ("BOUND_NODBG=" + $NoDebugForKey.IsPresent)\n'
        + 'Write-Host ("BOUND_KILL=" + $KillExisting)\n'
        + 'Write-Host ("BOUND_REQ=" + $RequireClosedClient.IsPresent)\n'
        + 'Write-Host ("BOUND_TIMEOUT=" + $TimeoutSeconds)\n'
    )
    transcript = _run_bootstrap_on_windows(
        tmp_path=tmp_path,
        script_body=script_body,
        args=args,
    )
    assert "active extraction failed" not in transcript
    for fragment in expected_fragments:
        assert fragment in transcript


@pytest.mark.parametrize(
    "args, expected_fragments",
    [
        (
            [
                r"C:\synthetic qq\versions\9.9.99\wrapper.node",
                "-TimeoutSeconds",
                "585",
                "-RequireClosedClient",
                "-NoDebugForKey",
            ],
            [
                r"BOUND_WN=C:\synthetic qq\versions\9.9.99\wrapper.node",
                "BOUND_NODBG=True",
                "BOUND_KILL=True",
                "BOUND_REQ=True",
                "BOUND_TIMEOUT=585",
            ],
        ),
        (
            [
                "-TimeoutSeconds",
                "90",
                "-NoDebugForKey",
            ],
            [
                "BOUND_WN=",
                "BOUND_NODBG=True",
                "BOUND_KILL=True",
                "BOUND_REQ=False",
                "BOUND_TIMEOUT=90",
            ],
        ),
    ],
)
def test_windows_powershell_binds_qq_positional_and_named_parameters(
    tmp_path,
    args,
    expected_fragments,
):
    script_body = (
        _QQ_PARAM_BLOCK
        + "Set-StrictMode -Version 2.0\n"
        + "$ErrorActionPreference = 'Stop'\n"
        + 'Write-Host ("BOUND_WN=" + $WrapperNodePath)\n'
        + 'Write-Host ("BOUND_NODBG=" + $NoDebugForKey.IsPresent)\n'
        + 'Write-Host ("BOUND_KILL=" + $KillExisting)\n'
        + 'Write-Host ("BOUND_REQ=" + $RequireClosedClient.IsPresent)\n'
        + 'Write-Host ("BOUND_TIMEOUT=" + $TimeoutSeconds)\n'
    )
    transcript = _run_bootstrap_on_windows(
        tmp_path=tmp_path,
        script_body=script_body,
        args=args,
    )
    assert "active extraction failed" not in transcript
    for fragment in expected_fragments:
        assert fragment in transcript


def test_windows_powershell_bootstrap_still_rejects_digest_mismatch(tmp_path):
    script_body = _WECHAT_PARAM_BLOCK + 'Write-Host "MUST_NOT_RUN"\n'
    transcript = _run_bootstrap_on_windows(
        tmp_path=tmp_path,
        script_body=script_body,
        args=["-TimeoutSeconds", "30", "-NoDebugForKey"],
        tamper_digest=True,
    )
    assert "MUST_NOT_RUN" not in transcript
