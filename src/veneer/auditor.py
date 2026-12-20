"""Log auditor for detecting honeypot tells and per-deployment canary hits."""

from __future__ import annotations

import collections
import json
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

    return summary
