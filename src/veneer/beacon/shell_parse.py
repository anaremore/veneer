"""Shell command-line splitting and small expansion helpers (parse only, never executes)."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import posixpath
import re
import shlex
from typing import Any

from . import state
from .limits import _DOCKER_SHELLS, _SLEEP_MULT, _SLEEP_RE, _STDERR_REDIR_RE


def _unwrap_docker_cmd(cmd: Any) -> tuple[str, str]:
    """Return ``(shell_script, exec_wrapper_cmd)`` for a Docker Cmd list or string."""
    if isinstance(cmd, list):
        parts = [str(x) for x in cmd if x is not None]
        if not parts:
            return "", ""
        exe = parts[0].rsplit("/", 1)[-1].lower()
        if exe == "busybox" and len(parts) >= 4 and parts[1].lower() in _DOCKER_SHELLS:
            parts = parts[1:]
            exe = parts[0].rsplit("/", 1)[-1].lower()
        if exe in _DOCKER_SHELLS and len(parts) >= 3 and parts[1].startswith("-") and "c" in parts[1][1:]:
            script = parts[2]
            return script, f"{exe} {parts[1]} {script}"
        return shlex.join(parts), ""
    return str(cmd or ""), ""


def _split_shell_pipeline(seg: str) -> list[str]:
    stages: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    for ch in seg:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\" and not in_single:
            buf.append(ch)
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            continue
        if ch == "|" and not in_single and not in_double:
            part = "".join(buf).strip()
            if part:
                stages.append(part)
            buf = []
            continue
        buf.append(ch)
    part = "".join(buf).strip()
    if part:
        stages.append(part)
    return stages


def _apply_pipe_filter(lines: list[str], stage: str) -> list[str]:
    clean = _STDERR_REDIR_RE.sub("", stage).strip()
    try:
        tokens = shlex.split(clean)
    except ValueError:
        tokens = clean.split()
    if not tokens:
        return lines
    cmd0 = tokens[0].rsplit("/", 1)[-1].lower()
    args = tokens[1:]
    if cmd0 in ("head", "tail"):
        n = 10
        i = 0
        while i < len(args):
            a = args[i]
            if a == "-n" and i + 1 < len(args):
                with contextlib.suppress(ValueError):
                    n = max(0, int(args[i + 1]))
                i += 2
                continue
            if a.startswith("-n") and a[2:].isdigit():
                n = max(0, int(a[2:]))
            elif a.startswith("-") and a[1:].isdigit():
                n = max(0, int(a[1:]))
            i += 1
        if cmd0 == "head":
            return lines[:n]
        return lines[-n:] if n > 0 else []
    if cmd0 == "grep":
        invert = False
        ignore_case = False
        fixed = False
        pat: str | None = None
        i = 0
        while i < len(args):
            a = args[i]
            if a == "-e" and i + 1 < len(args):
                pat = args[i + 1]
                i += 2
                continue
            if a.startswith("-") and a != "-":
                if "v" in a[1:]:
                    invert = True
                if "i" in a[1:]:
                    ignore_case = True
                if "F" in a[1:]:
                    fixed = True
                i += 1
                continue
            if pat is None:
                pat = a
            i += 1
        if pat is None:
            return lines
        flags = re.IGNORECASE if ignore_case else 0
        # Attacker-supplied pattern: only short, group-free regexes with at most one
        # quantifier run as regex (no ReDoS); others match literally.
        if len(pat) > 64 or "(" in pat or "{" in pat or sum(pat.count(q) for q in "*+?") > 1:
            fixed = True
        out: list[str] = []
        for line in lines:
            if fixed:
                matched = (pat.lower() in line.lower()) if ignore_case else (pat in line)
            else:
                try:
                    matched = bool(re.search(pat, line[:state._MAX_GREP_LINE], flags))
                except re.error:
                    matched = (pat.lower() in line.lower()) if ignore_case else (pat in line)
            if matched != invert:
                out.append(line)
        return out
    if cmd0 == "wc":
        joined = ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8", errors="replace")
        if any(a == "-c" or (a.startswith("-") and "c" in a[1:]) for a in args):
            return [str(len(joined))]
        if any(a == "-l" or (a.startswith("-") and "l" in a[1:]) for a in args):
            return [str(len(lines))]
        words = sum(len(ln.split()) for ln in lines)
        return [f"{len(lines)} {words} {len(joined)}"]
    if cmd0 == "base64" and any(a in ("-d", "--decode") for a in args):
        raw_b64 = "".join(lines).strip()
        try:
            decoded = base64.b64decode(raw_b64, validate=False).decode("utf-8", errors="replace")
            return decoded.splitlines() if decoded else [""]
        except ValueError:  # binascii.Error: not valid base64, pass the text through
            return lines
    if cmd0 == "sha256sum":
        payload = ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8", errors="replace")
        return [f"{hashlib.sha256(payload).hexdigest()}  -"]
    if cmd0 == "md5sum":
        payload = ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8", errors="replace")
        return [f"{hashlib.md5(payload).hexdigest()}  -"]
    if cmd0 == "cat":
        return lines
    return lines


def _capped_sub(pattern: str, repl: Any, text: str) -> str:
    """``re.sub`` that stops substituting once the result reaches the output cap."""
    out: list[str] = []
    size = pos = 0
    for m in re.finditer(pattern, text):
        piece = text[pos : m.start()] + repl(m)
        pos = m.end()
        out.append(piece)
        size += len(piece)
        if size >= state._MAX_SYNTH_BYTES:
            break
    else:
        out.append(text[pos:])
    return "".join(out)[:state._MAX_SYNTH_BYTES]


def _set_shell_var(env_vars: dict[str, str], name: str, value: str) -> None:
    """Assign a shell variable; values and the whole environment are size-capped."""
    value = value[:state._MAX_SYNTH_BYTES]
    used = sum(len(v) for k, v in env_vars.items() if k != name)
    env_vars[name] = value[: max(0, state._MAX_ENV_BYTES - used)]


def _expand_echo_text(text: str, ctx: dict[str, Any], env_vars: dict[str, str], exec_wrapper_cmd: str) -> str:
    # Deferred: shell_engine and pysandbox import this module (parse helpers) back.
    from .pysandbox import _eval_simple_arith
    from .shell_engine import _synthesize_docker_segments

    def _sub_cmd(m: re.Match[str]) -> str:
        inner = m.group(1)
        res = _synthesize_docker_segments(inner, ctx, exec_wrapper_cmd, env_vars=env_vars)
        return " ".join(res)

    text = _capped_sub(r"\$\(\(([^()]+)\)\)", lambda am: _eval_simple_arith(am.group(1)), text)
    text = _capped_sub(r"\$\(([^()]+)\)", _sub_cmd, text)
    text = _capped_sub(
        r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)",
        lambda vm: env_vars.get(vm.group(1) or vm.group(2) or "", vm.group(0)),
        text,
    )
    return text


def _match_host_path(path: str, ctx: dict[str, Any]) -> str | None:
    """If ``path`` refers to the host filesystem via a host bind mount (or chroot), return host-relative path."""
    norm = posixpath.normpath(path)
    if ctx.get("in_host_root"):
        return norm if norm.startswith("/") else None
    for mount in ctx.get("host_mounts") or ():
        if norm == mount:
            return "/"
        if norm.startswith(mount + "/"):
            return norm[len(mount) :]
    return None


def _parse_sleep_duration(entrypoint: str) -> float:
    total = 0.0
    for m in _SLEEP_RE.finditer(entrypoint):
        val = float(m.group(1))
        unit = m.group(2)
        total += val * _SLEEP_MULT.get(unit, 1.0)
    return total


def _split_shell_segments_with_ops(cmd: str) -> list[tuple[str, str]]:
    """Split shell command into ``(preceding_op, segment)`` pairs honoring quotes."""
    segments: list[tuple[str, str]] = []
    buf: list[str] = []
    prev_op = ""
    in_single = False
    in_double = False
    escaped = False
    i = 0
    n = len(cmd)
    while i < n:
        ch = cmd[i]
        if escaped:
            buf.append(ch)
            escaped = False
            i += 1
            continue
        if ch == "\\" and not in_single:
            buf.append(ch)
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            i += 1
            continue
        if not in_single and not in_double:
            if ch in (";", "\n"):
                seg = "".join(buf).strip()
                if seg:
                    segments.append((prev_op, seg))
                buf = []
                prev_op = ";"
                i += 1
                continue
            if i + 1 < n and cmd[i : i + 2] in ("&&", "||"):
                op = cmd[i : i + 2]
                seg = "".join(buf).strip()
                if seg:
                    segments.append((prev_op, seg))
                buf = []
                prev_op = op
                i += 2
                continue
            if ch == "&" and (not buf or buf[-1] != ">") and cmd[i + 1 : i + 2] != ">":
                seg = "".join(buf).strip()
                if seg:
                    segments.append((prev_op, seg))
                buf = []
                prev_op = "&"
                i += 1
                continue
        buf.append(ch)
        i += 1
    seg = "".join(buf).strip()
    if seg:
        segments.append((prev_op, seg))
    return segments


def _split_shell_segments(cmd: str) -> list[str]:
    return [seg for _, seg in _split_shell_segments_with_ops(cmd)]
