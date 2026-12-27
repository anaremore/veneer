"""Ray job file-persistence probes must behave like a real host.

Probe seen on a sensor (2026-12-27): write a file in one job, read it back in the
next, list /dev/shm, and check the file's date. Each assertion below is a tell
that the fake Ray dashboard used to give away.
"""

from __future__ import annotations

import pytest

from veneer.beacon import state
from veneer.beacon.limits import _ANY_REDIR_RE, _OVERLAY_REDIR_RE, _unquoted_match
from veneer.beacon.ray_jobs import _ray_job_eval


@pytest.fixture(autouse=True)
def _clean_overlay():
    with state._SYNTH_TMP_LOCK:
        state._SYNTH_TMP_FILES.clear()
        state._SYNTH_TMP_DIRS.clear()
    yield
    with state._SYNTH_TMP_LOCK:
        state._SYNTH_TMP_FILES.clear()
        state._SYNTH_TMP_DIRS.clear()


def _run(cmd: str) -> str:
    return _ray_job_eval(cmd)[0]


def test_dev_shm_write_is_not_echoed_and_persists_across_jobs():
    out = _run("bash -c 'echo hi > /dev/shm/zz; ls -l /dev/shm/zz; cat /dev/shm/zz'")
    assert "> /dev/shm/zz" not in out
    assert "No such file" not in out
    assert out.rstrip().endswith("hi")
    # a later job sees the file and a real /dev/shm directory
    out2 = _run("bash -c 'ls -l /dev/shm/zz 2>&1; ls -la /dev/shm | head'")
    assert "No such file" not in out2
    assert "drwxrwxrwt" in out2
    assert out2.rstrip().endswith(" zz")


def test_overlay_file_dates_are_not_a_fixed_constant():
    out = _run("echo x > /tmp/zq; ls -l /tmp/zq")
    assert "Dec 18 12:00" not in out
    assert out.startswith("-rw-r--r-- 1 root root 2 ")


def test_redirect_outside_overlay_is_swallowed():
    assert _run("echo a > /etc/foo; echo done") == "done\n"
    assert _run("echo a >> /usr/local/bin/x && echo ok") == "ok\n"


def test_command_output_redirect_is_stored():
    out = _run("uname -a > /tmp/u; cat /tmp/u")
    assert out.startswith("Linux ")


def test_redirect_inside_quotes_is_not_a_redirect():
    assert _unquoted_match(_ANY_REDIR_RE, "python3 -c \"print('a > /b')\"") is None
    assert _unquoted_match(_OVERLAY_REDIR_RE, "echo 'x > /tmp/y'") is None
    assert _unquoted_match(_OVERLAY_REDIR_RE, "echo x > /tmp/y") is not None


def test_dev_tcp_egress_check_is_not_treated_as_a_file_write():
    assert _unquoted_match(_ANY_REDIR_RE, "cat < /dev/null > /dev/tcp/example.net/443") is None


def test_test_d_sees_dev_shm():
    assert _run("test -d /dev/shm && echo SHM") == "SHM\n"
