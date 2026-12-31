"""Where emulation stops short gets logged, and `veneer audit` ranks it."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

import pytest

from veneer.auditor import audit_logs
from veneer.cli import main


def _ev(eventid: str, ts: str, session: str = "s1", **fields: Any) -> str:
    return json.dumps({"eventid": eventid, "timestamp": ts, "session": session, "src_ip": "203.0.113.9", **fields})


def _log(tmp_path: Path) -> Path:
    lines = [
        _ev("cowrie.python.unsupported", "2026-12-31T10:00:00Z", reason="generator/decorator", line=3, snippet="def g():"),
        _ev("cowrie.python.unsupported", "2026-12-31T10:00:01Z", reason="generator/decorator", line=9, snippet="@cache"),
        _ev("cowrie.python.unsupported", "2026-12-31T10:00:02Z", reason="context manager", line=1, snippet="with x:"),
        _ev("cowrie.elf.skipped", "2026-12-31T10:00:03Z", reason="dynamic_elf", arch="x86_64", size=5_000_000),
        _ev("cowrie.elf.emulated", "2026-12-31T10:00:04Z", status="ok"),
    ]
    # A person: commands seconds apart, leaving after nvidia-smi.
    for i, cmd in enumerate(["uname -a", "cat /proc/cpuinfo", "lscpu", "/usr/bin/nvidia-smi -q"]):
        lines.append(_ev("cowrie.command.input", f"2026-12-31T11:00:{i * 7:02d}Z", "human", input=cmd))
    # A bot: the same commands back to back.
    for i, cmd in enumerate(["uname -a", "nproc", "free -m", "exit"]):
        lines.append(_ev("cowrie.command.input", f"2026-12-31T12:00:00.{i}Z", "bot", input=cmd))
    log = tmp_path / "cowrie.json"
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return log


def test_audit_ranks_fallbacks_and_human_drop_off(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    log = _log(tmp_path)
    s = audit_logs([log])
    assert s.python_unsupported.most_common(1) == [("generator/decorator", 2)]
    assert s.python_snippets["context manager"] == "with x:"
    assert s.elf_skipped == {"dynamic_elf": 1}
    assert s.elf_emulated == {"ok": 1}
    assert s.human_sessions == 1
    assert s.drop_off_last == {"nvidia-smi": 1}
    assert s.drop_off_tails["nvidia-smi"] == ["cat /proc/cpuinfo", "lscpu", "/usr/bin/nvidia-smi -q"]

    assert main(["audit", "--log", str(log), "--canaries", ""]) == 0
    out = capsys.readouterr().out
    assert "2  generator/decorator  e.g. def g():" in out
    assert "skipped: dynamic_elf" in out
    assert "Human-paced sessions: 1" in out and "nvidia-smi" in out


def test_python_emulator_logs_where_it_stopped() -> None:
    pytest.importorskip("twisted")
    from cowrie.commands import pyinterp

    out: list[str] = []
    dispatch = mock.Mock()
    cmd = SimpleNamespace(
        fs=None, environ={}, cwd="/root", user={"uid": 0},
        write=out.append, errorWrite=out.append,
        protocol=SimpleNamespace(events=SimpleNamespace(dispatch=dispatch)),
    )
    source = "print('start')\ndef g():\n    yield 1\nfor x in g():\n    print(x)\n"
    pyinterp.run_program(cmd, source, "/tmp/t.py", ["/tmp/t.py"], None)
    assert dispatch.call_count == 1
    eventid, _fmt = dispatch.call_args.args
    fields = dispatch.call_args.kwargs
    assert eventid == "cowrie.python.unsupported"
    assert fields["reason"] and fields["line"] >= 2 and fields["filename"] == "/tmp/t.py"
    assert len(fields["source_sha256"]) == 64

    dispatch.reset_mock()
    pyinterp.run_program(cmd, "print(1 + 1)\n", "<string>", ["-c"], None)
    dispatch.assert_not_called()
