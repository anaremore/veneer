"""Log auditor for detecting honeypot tells and per-deployment canary hits."""

from __future__ import annotations

import collections
import datetime
import itertools
import json
import statistics
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class AuditSummary:
    total_events: int = 0
    unique_ips: set[str] = field(default_factory=set)
    successful_logins: int = 0
    failed_commands: collections.Counter[str] = field(default_factory=collections.Counter)
    canary_hits: list[dict[str, Any]] = field(default_factory=list)
    captured_files: int = 0
    missing_paths: list[Path] = field(default_factory=list)
    # Where the emulation stops short: what to build next.
    python_unsupported: collections.Counter[str] = field(default_factory=collections.Counter)
    python_snippets: dict[str, str] = field(default_factory=dict)
    elf_skipped: collections.Counter[str] = field(default_factory=collections.Counter)
    elf_emulated: collections.Counter[str] = field(default_factory=collections.Counter)
    # "pool:<url>", "wallet:<coin:addr>", "family:<name>" from binaries read but not run.
    elf_indicators: collections.Counter[str] = field(default_factory=collections.Counter)
    # Human-paced sessions: the command each ended on, and the last few before it.
    human_sessions: int = 0
    drop_off_last: collections.Counter[str] = field(default_factory=collections.Counter)
    drop_off_tails: dict[str, list[str]] = field(default_factory=dict)


# A session counts as human-paced when it ran at least this many commands with
# a median gap between them of at least this many seconds (bots fire theirs
# back to back).
HUMAN_MIN_COMMANDS = 3
HUMAN_MEDIAN_GAP_S = 1.5
TAIL_LEN = 3


def _ts(ev: dict[str, Any]) -> float | None:
    raw = ev.get("timestamp")
    if not isinstance(raw, str):
        return None
    try:
        return datetime.datetime.fromisoformat(raw.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _first_word(cmd: str) -> str:
    words = cmd.split()
    return words[0].rsplit("/", 1)[-1] if words else ""


def _finish_sessions(summary: AuditSummary, sessions: dict[str, list[tuple[float, str]]]) -> None:
    for cmds in sessions.values():
        if len(cmds) < HUMAN_MIN_COMMANDS:
            continue
        cmds.sort(key=lambda c: c[0])
        gaps = [b[0] - a[0] for a, b in itertools.pairwise(cmds)]
        if statistics.median(gaps) < HUMAN_MEDIAN_GAP_S:
            continue
        summary.human_sessions += 1
        last = _first_word(cmds[-1][1])
        if not last:
            continue
        summary.drop_off_last[last] += 1
        summary.drop_off_tails.setdefault(last, [c[1][:120] for c in cmds[-TAIL_LEN:]])


def audit_logs(log_paths: list[Path], canaries_path: Path | None = None) -> AuditSummary:
    """Parse Cowrie/Veneer JSONL logs and flag tells and canary token hits.

    Requested files that do not exist are listed in ``missing_paths``, so an empty result
    cannot be mistaken for a clean one.
    """
    summary = AuditSummary()

    canary_tokens: dict[str, str] = {}
    if canaries_path and not canaries_path.is_file():
        summary.missing_paths.append(canaries_path)
    elif canaries_path:
        data = json.loads(canaries_path.read_text(encoding="utf-8"))
        tokens = dict(data.get("tokens") or {})
        # canary_domain/sensor_tag are lookup metadata, not secrets: the bare zone or
        # an 8-hex tag would match unrelated events. The per-sensor callback hosts are
        # the real tripwires (an attacker curl-ing one from the shell is a hit).
        tokens.pop("canary_domain", None)
        tokens.pop("sensor_tag", None)
        callbacks = tokens.pop("callback_hosts", None)
        if isinstance(callbacks, dict):
            tokens.update({f"callback_{k}": v for k, v in callbacks.items()})
        for name, token in tokens.items():
            if isinstance(token, str) and token:
                canary_tokens[token] = name

    sessions: dict[str, list[tuple[float, str]]] = collections.defaultdict(list)
    for path in log_paths:
        if not path.is_file():
            summary.missing_paths.append(path)
            continue
        with path.open("r", encoding="utf-8", errors="ignore") as fh:
            for raw_line in fh:
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(ev, dict):
                    continue

                summary.total_events += 1
                src_ip = ev.get("src_ip")
                if isinstance(src_ip, str) and src_ip:
                    summary.unique_ips.add(src_ip)

                eventid = str(ev.get("eventid", ""))
                if eventid == "cowrie.login.success":
                    summary.successful_logins += 1
                elif eventid == "cowrie.command.failed":
                    cmd = str(ev.get("input", "")).strip()
                    if cmd:
                        summary.failed_commands[cmd.split()[0]] += 1
                elif eventid in ("cowrie.session.file_download", "cowrie.session.file_upload"):
                    summary.captured_files += 1
                elif eventid == "cowrie.python.unsupported":
                    reason = str(ev.get("reason") or "unsupported")
                    summary.python_unsupported[reason] += 1
                    summary.python_snippets.setdefault(reason, str(ev.get("snippet") or "")[:120])
                elif eventid == "cowrie.elf.analyzed":
                    for key, label in (("pools", "pool"), ("wallets", "wallet"), ("families", "family"), ("endpoints", "endpoint")):
                        for value in ev.get(key) or ():
                            summary.elf_indicators[f"{label}:{value}"] += 1
                elif eventid == "cowrie.elf.skipped":
                    summary.elf_skipped[str(ev.get("reason") or "unknown")] += 1
                elif eventid == "cowrie.elf.emulated":
                    summary.elf_emulated[str(ev.get("status") or "unknown")] += 1
                elif eventid == "cowrie.command.input":
                    sid, ts = ev.get("session"), _ts(ev)
                    cmd = str(ev.get("input", "")).strip()
                    if isinstance(sid, str) and ts is not None and cmd:
                        sessions[sid].append((ts, cmd))

                if canary_tokens:
                    serialized = json.dumps(ev)
                    for token, name in canary_tokens.items():
                        if token in serialized:
                            summary.canary_hits.append(
                                {
                                    "canary": name,
                                    "src_ip": src_ip,
                                    "eventid": eventid,
                                    "timestamp": ev.get("timestamp"),
                                }
                            )

    _finish_sessions(summary, sessions)
    return summary
