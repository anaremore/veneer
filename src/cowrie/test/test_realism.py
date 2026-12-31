# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Regression tests for behaviour that used to give the honeypot away:
# ABOUTME: curl -w, background jobs, tilde expansion, /dev nodes, stat, od, ps.

from __future__ import annotations

import os
import re
import tempfile
import unittest
from typing import Any
from unittest import mock

from twisted.internet import defer
from twisted.internet.task import Clock
from twisted.web.http_headers import Headers

from cowrie.commands import curl as curlmod
from cowrie.core import download
from cowrie.core.artifact import Artifact
from cowrie.shell import devices, elfsynth, fs, jobs
from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.ssh.transport import HoneyPotSSHTransport
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

PROMPT = b"root@unitTest:~# "


class ShellCase(unittest.TestCase):
    """Runs lines in an interactive root shell and returns what they print."""

    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.tr.clear()

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def run_line(self, line: str) -> bytes:
        self.tr.clear()
        self.proto.lineReceived(line.encode() + b"\n")
        out = self.tr.value()
        # Drop the prompt the shell prints when it is ready again.
        return re.sub(rb"root@unitTest:[^#]*# $", b"", out)


class WriteOutRenderingTests(unittest.TestCase):
    INFO = {
        "http_code": 200,
        "size_download": 1256,
        "time_total": 0.0123456,
        "content_type": "text/html",
        "exitcode": 0,
        "remote_ip": "198.51.100.7",
    }

    def render(self, fmt: str, ok: bool = True) -> list[tuple[int, str]]:
        return curlmod.render_write_out(fmt, self.INFO, ok)

    def text(self, fmt: str, ok: bool = True) -> str:
        return "".join(t for fd, t in self.render(fmt, ok) if fd == 1)

    def test_variables_escapes_and_percent(self) -> None:
        self.assertEqual(
            self.text(r"%{http_code} %{size_download}B %{time_total}s 100%%\n"),
            "200 1256B 0.012346s 100%\n",
        )

    def test_failed_transfer_code_is_zero_padded(self) -> None:
        info = dict(self.INFO, http_code=0)
        out = curlmod.render_write_out("%{http_code}", info, False)
        self.assertEqual(out, [(1, "000")])

    def test_unknown_variable_warns_on_stderr(self) -> None:
        self.assertIn(
            (2, "curl: unknown --write-out variable: 'nope'\n"),
            self.render("%{nope}x"),
        )

    def test_names_are_case_insensitive(self) -> None:
        self.assertEqual(self.text("%{HTTP_CODE}"), "200")

    def test_stream_switch_and_onerror(self) -> None:
        pieces = self.render("a%{stderr}b%{stdout}c")
        self.assertEqual(pieces, [(1, "a"), (2, "b"), (1, "c")])
        self.assertEqual(self.text("ok%{onerror}fail", ok=True), "ok")
        self.assertEqual(self.text("ok%{onerror}fail", ok=False), "okfail")

    def test_unterminated_brace_and_stray_percent(self) -> None:
        self.assertEqual(self.text("%{http_code"), "%{http_code")
        self.assertEqual(self.text("%d"), "%d")

    def test_json_lists_every_variable_then_curl_version(self) -> None:
        text = self.text("%{json}")
        self.assertTrue(text.startswith('{"content_type":"text/html",'))
        self.assertIn('"http_code":200,', text)
        self.assertIn('"referer":null,', text)
        self.assertTrue(text.endswith('"curl_version":"' + curlmod.LIBCURL_VERSION + '"}'))

    def test_progress_meter_columns(self) -> None:
        self.assertEqual(curlmod._max5(1256), " 1256")
        self.assertEqual(curlmod._max5(250000), " 244k")
        self.assertEqual(curlmod._max5(52 * 1024 * 1024), "52.0M")
        self.assertEqual(curlmod._time2str(0.4), "--:--:--")
        self.assertEqual(curlmod._time2str(61), " 0:01:01")

    def test_warning_wraps_like_curl(self) -> None:
        text = curlmod.curl_warning(
            "Failed to create the file /nonexistent/dir/file: No such file or directory"
        )
        self.assertEqual(
            text,
            "Warning: Failed to create the file /nonexistent/dir/file: No such file or \n"
            "Warning: directory\n",
        )


class CurlCommandTests(ShellCase):
    BODY = b"payload-bytes\n"

    def setUp(self) -> None:
        super().setUp()
        self.tmpdir = tempfile.mkdtemp()
        self._orig_artifact_dir = Artifact.artifactDir
        Artifact.artifactDir = self.tmpdir
        # Every test fetches from the same address and source.
        download.reset_outbound_budgets()

    def tearDown(self) -> None:
        Artifact.artifactDir = self._orig_artifact_dir
        super().tearDown()
        for name in os.listdir(self.tmpdir):
            os.remove(os.path.join(self.tmpdir, name))
        os.rmdir(self.tmpdir)

    def serve(self, line: str, code: int = 200) -> bytes:
        """Run a curl line with the network stubbed to answer BODY."""
        response = mock.Mock(length=len(self.BODY), code=code, phrase=b"OK")
        response.headers = Headers({b"content-type": [b"text/plain"]})
        response.request = None

        def fake_collect(resp: Any, collector: Any) -> Any:
            collector(self.BODY)
            return defer.succeed(None)

        with (
            mock.patch(
                "cowrie.core.download.treq.get",
                lambda url, agent=None, **kw: defer.succeed(response),
            ),
            mock.patch(
                "cowrie.core.download.treq.head",
                lambda url, agent=None, **kw: defer.succeed(response),
            ),
            mock.patch("cowrie.commands.curl.collect_body", fake_collect),
            mock.patch("cowrie.commands.curl.abort_body", lambda r: None),
            # Every test fetches from the same address.
            mock.patch.object(curlmod.curl_rate_limiter, "check", lambda host: True),
        ):
            return self.run_line(line)

    def test_body_discarded_requests_stop_after_the_probe_budget(self) -> None:
        # A few -o /dev/null requests pass (bots check connectivity that way);
        # past the probe budget they are not sent at all, which stops relays
        # that probe status codes or enumerate tokens through the sensor.
        line = "curl -s -o /dev/null -w '%{http_code}\\n' http://8.8.8.8/x"
        outs = [self.serve(f"{line}{i}") for i in range(3)]
        self.assertEqual(outs, [b"200\n"] * 3)
        with mock.patch.object(curlmod, "resolve_allowed") as resolve:
            out = self.serve(line + "-unseen")
        resolve.assert_not_called()
        self.assertEqual(out, b"000\n")
        # /dev/null stays a character device.
        node = self.proto.fs.getfile("/dev/null")
        self.assertEqual(node[fs.A_TYPE], fs.T_CHR)

    def test_spent_probe_budget_replays_the_last_status_for_a_seen_url(self) -> None:
        # A bot repeating its connectivity check keeps seeing what it saw;
        # nothing goes out for the replay.
        line = "curl -s -o /dev/null -w '%{http_code}\\n' http://8.8.8.8/check"
        self.assertEqual(self.serve(line, code=301), b"301\n")
        for i in range(2):
            self.serve(f"curl -s -o /dev/null http://8.8.8.8/other{i}")
        with mock.patch.object(curlmod, "resolve_allowed") as resolve:
            out = self.serve(line)
            head = self.serve("curl -sI http://8.8.8.8/check")
        resolve.assert_not_called()
        self.assertEqual(out, b"301\n")
        # A HEAD of the same URL was never fetched for real: it times out.
        self.assertEqual(head, b"")

    def test_replayed_head_request_prints_the_cached_headers(self) -> None:
        line = "curl -sI http://8.8.8.8/h"
        first = self.serve(line)
        self.assertIn(b"content-type: text/plain", first.lower())
        for i in range(2):
            self.serve(f"curl -sI http://8.8.8.8/h{i}")
        with mock.patch.object(curlmod, "resolve_allowed") as resolve:
            again = self.serve(line)
        resolve.assert_not_called()
        self.assertTrue(again.startswith(b"HTTP/1.1 200 OK\r\n"), again)
        self.assertIn(b"content-type: text/plain", again.lower())

    def test_write_out_after_body(self) -> None:
        out = self.serve("curl -s -w '[%{http_code} %{size_download}]' http://8.8.8.8/x")
        self.assertEqual(out, self.BODY + b"[200 14]")

    def test_fail_on_http_error(self) -> None:
        out = self.serve("curl -fsS http://8.8.8.8/x; echo rc=$?", code=404)
        self.assertEqual(
            out, b"curl: (22) The requested URL returned error: 404\nrc=22\n"
        )
        out = self.serve("curl -fs http://8.8.8.8/x; echo rc=$?", code=404)
        self.assertEqual(out, b"rc=22\n")

    def test_progress_meter_when_output_is_piped(self) -> None:
        out = self.serve("curl http://8.8.8.8/x | cat")
        self.assertTrue(out.startswith(b"  % Total    % Received % Xferd"), out)
        self.assertIn(b"\r100    14  100    14    0     0", out)
        self.assertTrue(out.endswith(self.BODY), out)

    def test_no_meter_when_writing_to_the_terminal(self) -> None:
        self.assertEqual(self.serve("curl http://8.8.8.8/x"), self.BODY)

    def test_options_and_version(self) -> None:
        self.assertTrue(self.run_line("curl -V").startswith(b"curl 7.81.0 (x86_64-pc-linux-gnu)"))
        self.assertEqual(
            self.run_line("curl --bogus http://x; echo $?"),
            b"curl: option --bogus: is unknown\n"
            b"curl: try 'curl --help' or 'curl --manual' for more information\n2\n",
        )
        self.assertEqual(
            self.run_line("curl -o; echo $?"),
            b"curl: option -o: requires parameter\n"
            b"curl: try 'curl --help' or 'curl --manual' for more information\n2\n",
        )
        self.assertEqual(
            self.run_line("curl; echo $?"),
            b"curl: no URL specified!\n"
            b"curl: try 'curl --help' or 'curl --manual' for more information\n2\n",
        )

    def test_local_service_status_codes(self) -> None:
        out = self.run_line("curl -s -w ' %{http_code}' http://localhost:8000/v1/models")
        self.assertEqual(out, b'{"detail":"Unauthorized"}\n 401')
        out = self.run_line("curl -sS -w '%{http_code}' http://localhost:4444/; echo \" $?\"")
        self.assertRegex(
            out,
            rb"^curl: \(7\) Failed to connect to localhost port 4444 after \d+ ms: "
            rb"Connection refused\n000 7\n$",
        )


class TimeKeywordTests(ShellCase):
    def test_time_reports_on_stderr_after_the_command(self) -> None:
        out = self.run_line("time echo hi; echo rc=$?")
        self.assertRegex(
            out,
            rb"^hi\n\nreal\t0m0\.\d{3}s\nuser\t0m0\.\d{3}s\nsys\t0m0\.\d{3}s\nrc=0\n$",
        )

    def test_time_keeps_the_command_status_and_redirects(self) -> None:
        out = self.run_line("time false 2>/dev/null; echo rc=$?")
        # The redirection is the command's: bash still reports on its own stderr.
        self.assertRegex(out, rb"^\nreal\t0m0\.\d{3}s\nuser\t[^\n]+\nsys\t[^\n]+\nrc=1\n$")

    def test_time_posix_format(self) -> None:
        out = self.run_line("time -p true")
        self.assertRegex(out, rb"^real \d+\.\d\d\nuser \d+\.\d\d\nsys \d+\.\d\d\n$")


class CopiedBinaryTests(ShellCase):
    def test_copied_binary_runs_as_the_original(self) -> None:
        want = self.run_line("uname -a")
        self.assertTrue(want.startswith(b"Linux "), want)
        self.assertEqual(self.run_line("cp /bin/uname /tmp/q_123; /tmp/q_123 -a"), want)
        self.assertEqual(self.run_line("cd /tmp; ./q_123 -a"), want)
        self.assertEqual(self.run_line("mv /tmp/q_123 /tmp/r; /tmp/r -a"), want)

    def test_hard_link_runs_as_the_original(self) -> None:
        want = self.run_line("uname -s")
        self.assertEqual(self.run_line("ln /usr/bin/uname /tmp/hl; /tmp/hl -s"), want)

    def test_copy_stands_for_the_original_bytes(self) -> None:
        # A file with no stored bytes reads as an image synthesized from a
        # path; a copy synthesizes from the original's, so md5sum matches.
        self.run_line("cp /bin/uname /tmp/u2")
        node = self.proto.fs.getfile("/tmp/u2")
        self.assertEqual(self.proto.fs.content_origin("/tmp/u2", node), "/bin/uname")
        self.run_line("cp /tmp/u2 /tmp/u2b")
        node = self.proto.fs.getfile("/tmp/u2b")
        self.assertEqual(self.proto.fs.content_origin("/tmp/u2b", node), "/bin/uname")

    def test_overwritten_copy_is_no_longer_the_original(self) -> None:
        self.run_line("cp /bin/uname /tmp/u3")
        node = self.proto.fs.getfile("/tmp/u3")
        script = b"#!/bin/sh\necho mine\n"
        node[fs.A_CONTENTS] = script
        node[fs.A_SIZE] = len(script)
        self.assertEqual(self.proto.fs.content_origin("/tmp/u3", node), "/tmp/u3")
        self.assertEqual(self.run_line("/tmp/u3"), b"mine\n")


class BackgroundJobTests(ShellCase):
    def test_statements_after_ampersand_run(self) -> None:
        self.assertEqual(self.run_line("echo a & echo b"), b"a\nb\n")

    def test_job_runs_in_a_subshell(self) -> None:
        self.assertEqual(self.run_line("cd /tmp & pwd"), b"/root\n")
        self.assertEqual(self.run_line("X=1 & echo ${X:-unset}"), b"unset\n")
        self.assertEqual(self.run_line("exit 3 & echo alive"), b"alive\n")

    def test_status_and_pid(self) -> None:
        self.assertEqual(self.run_line("false & echo $?"), b"0\n")
        self.assertRegex(self.run_line("true & echo $!"), rb"^\d+\n$")

    def test_sleep_in_background_does_not_block(self) -> None:
        self.assertEqual(self.run_line("sleep 30 & echo next"), b"next\n")

    def test_leading_ampersand_is_a_syntax_error(self) -> None:
        self.assertIn(b"syntax error near unexpected token `&'", self.run_line("& echo x"))


class ExpansionTests(ShellCase):
    def test_tilde(self) -> None:
        self.assertEqual(
            self.run_line('echo ~ ~/x a=~ "~" \\~ ~nosuchuser P=/a:~/b'),
            b"/root /root/x a=/root ~ ~ ~nosuchuser P=/a:/root/b\n",
        )

    def test_cd_dash_and_pwd_variables(self) -> None:
        self.assertEqual(self.run_line("cd /tmp; cd -; echo $PWD $OLDPWD"), b"/root\n/root /tmp\n")

    def test_while_read_reaches_the_end_of_long_input(self) -> None:
        """A bot pipes `top -b` (1500+ lines on a big host) into a while-read
        loop and looks for the status line it printed last; a loop cut off at
        1000 passes never saw it and the bot left. Only the input bounds the
        loop; a loop that reads nothing still stops."""
        self.assertEqual(
            self.run_line(
                '{ seq 1 3000; echo "S:$?"; } | while IFS= read -r l; do '
                'case "$l" in S:*) echo "$l";; esac; done'
            ),
            b"S:0\n",
        )
        self.assertEqual(self.run_line("n=0; while true; do n=$((n+1)); done; echo $n"), b"1000\n")

    def test_command_substitution_keeps_long_output(self) -> None:
        """`r=$(top -b -n 1; echo S:$?)` is ~150 KB; capped at 64 KiB the
        marker at the end was lost."""
        self.assertEqual(
            self.run_line('r=$(seq 1 40000; echo END); echo "${#r} ${r: -3}"'),
            b"228897 END\n",
        )

    def test_star_literal_affix_removal_on_long_values(self) -> None:
        self.assertEqual(
            self.run_line('r=$(seq 1 9000; echo S:0); a=${r##*S}; b=${r%%0*}; c=${r#*8999}; echo "$a ${#b} ${#c}"'),
            b":0 19 9\n",
        )
        self.assertEqual(
            self.run_line("p=/usr/local/bin/x.tar.gz; echo ${p##*/} ${p#*/} ${p%%.*} ${p%.*} ${p%/*} ${p##*.}"),
            b"x.tar.gz usr/local/bin/x.tar.gz /usr/local/bin/x /usr/local/bin/x.tar /usr/local/bin gz\n",
        )


class DeviceNodeTests(ShellCase):
    def test_ls_shows_device_numbers(self) -> None:
        self.assertRegex(
            self.run_line("ls -l /dev/null"),
            rb"^crw-rw-rw- 1 root root 1, 3 [A-Z][a-z]{2} [ \d]\d (\d\d:\d\d| \d{4}) /dev/null\n$",
        )

    def test_stat_file_and_test(self) -> None:
        self.assertEqual(
            self.run_line("stat -c '%F %t,%T %a' /dev/null"),
            b"character special file 1,3 666\n",
        )
        self.assertEqual(self.run_line("file /dev/null"), b"/dev/null: character special (1/3)\n")
        self.assertEqual(
            self.run_line("[ -c /dev/null ] && echo c; [ -f /dev/null ] || echo notfile"),
            b"c\nnotfile\n",
        )

    def test_device_table(self) -> None:
        self.assertEqual(devices.device_number("/dev/nvidia3"), (195, 3))
        self.assertEqual(devices.device_number("/dev/pts/7"), (136, 7))
        self.assertIsNone(devices.device_number("/etc/passwd"))
        text = devices.partitions_text()
        self.assertTrue(text.startswith("major minor  #blocks  name\n\n"))
        self.assertIn(" 259        0 1875374424 nvme0n1\n", text)
        self.assertIn("   9      127 29296875008 md127\n", text)


class StatTests(ShellCase):
    def test_default_layout(self) -> None:
        out = self.run_line("stat /etc/passwd").decode()
        self.assertRegex(out, r"^  File: /etc/passwd\n  Size: \d+ +\tBlocks: \d+ +IO Block: 4096   regular file\n")
        self.assertIn("Access: (0644/-rw-r--r--)  Uid: (    0/    root)   Gid: (    0/    root)\n", out)
        self.assertRegex(out, r"\n Birth: \d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{9} \+0000\n$")

    def test_format_flags(self) -> None:
        self.assertRegex(self.run_line("stat -c '%04a|%-6s|' /etc/passwd"), rb"^0644\|\d[\d ]{5}\|\n$")
        self.assertEqual(self.run_line("stat --printf '%n\\t%F\\n' /tmp"), b"/tmp\tdirectory\n")


class OdTests(ShellCase):
    def test_hex_bytes(self) -> None:
        self.assertEqual(self.run_line("printf 'AB' | od -An -tx1"), b" 41 42\n")

    def test_default_octal_words(self) -> None:
        self.assertEqual(
            self.run_line("printf 'AB' | od"),
            b"0000000 041101\n0000002\n",
        )


class ElfSynthesisTests(unittest.TestCase):
    def test_size_and_determinism(self) -> None:
        first = elfsynth.synthesize("/usr/bin/curl", 280800, "linux-x64-lsb")
        again = elfsynth.synthesize("/usr/bin/curl", 280800, "linux-x64-lsb")
        other = elfsynth.synthesize("/usr/bin/wget", 280800, "linux-x64-lsb")
        assert first is not None and other is not None
        self.assertEqual(len(first), 280800)
        self.assertEqual(first, again)
        self.assertNotEqual(first, other)
        self.assertEqual(first[:4], b"\x7fELF")

    def test_describe(self) -> None:
        raw = elfsynth.synthesize("/usr/bin/curl", 280800, "linux-x64-lsb")
        assert raw is not None
        text = elfsynth.describe(raw)
        self.assertTrue(text.startswith("ELF 64-bit LSB pie executable, x86-64"), text)
        self.assertIn("interpreter /lib64/ld-linux-x86-64.so.2", text)


class ProcessTableTests(ShellCase):
    def test_ps_custom_columns(self) -> None:
        out = self.run_line("ps -eo pid,comm | head -3").decode()
        self.assertRegex(out, r"^    PID COMMAND\n( +\d+ \S+\n){2}$")
        self.assertGreater(int(self.run_line("ps aux | wc -l")), 50)

    def test_sleep_units(self) -> None:
        self.assertIn(b"sleep: invalid time interval", self.run_line("sleep 1x"))

    def test_job_helpers(self) -> None:
        self.assertEqual(jobs.lifetime(["./agent", "--deadline", "180"]), 180.0)
        self.assertEqual(jobs.lifetime(["./agent", "--timeout=2m"]), 120.0)
        self.assertIsNone(jobs.lifetime(["./agent"]))
        self.assertEqual(jobs.classify("./xmrig -o pool.example:3333"), "cpu-miner")
        self.assertEqual(jobs.classify("./agent --server x"), "idle")


class TransportIdleTimeoutTests(unittest.TestCase):
    """After authentication the transport timeout is an idle timeout: client
    traffic (an SFTP upload in progress) keeps the connection open."""

    def make(self, clock: Clock, after_auth: bool) -> tuple[Any, list[bool]]:
        transport = HoneyPotSSHTransport.__new__(HoneyPotSSHTransport)
        transport.callLater = clock.callLater  # type: ignore[method-assign]
        transport.timeOut = None
        transport.timeoutCall = None
        transport._emit_connect_pending = False
        transport.buf = b""
        # Short of a full version line, dataReceived returns right after the
        # timeout bookkeeping.
        transport.gotVersion = False
        lost: list[bool] = []
        transport.timeoutConnection = lambda: lost.append(True)  # type: ignore[method-assign]
        transport.setTimeout(300)
        transport._idle_timer_running = after_auth
        return transport, lost

    def test_traffic_after_auth_resets_the_timeout(self) -> None:
        clock = Clock()
        transport, lost = self.make(clock, after_auth=True)
        clock.advance(299)
        transport.dataReceived(b"x")
        clock.advance(299)
        self.assertEqual(lost, [])
        clock.advance(2)
        self.assertEqual(lost, [True])

    def test_traffic_before_auth_does_not(self) -> None:
        clock = Clock()
        transport, lost = self.make(clock, after_auth=False)
        clock.advance(299)
        transport.dataReceived(b"x")
        clock.advance(2)
        self.assertEqual(lost, [True])


if __name__ == "__main__":
    unittest.main()
