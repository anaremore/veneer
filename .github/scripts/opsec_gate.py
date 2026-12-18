#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""OpSec leak gate: fail CI if tracked files leak operator secrets or static tells.

Rules (applied to `git ls-files`, text files only):
  canary       Static/public canary tokens (veneer.verifier._BANNED_PUBLIC_CANARIES).
               Allowed only in src/veneer/verifier.py, which defines the denylist.
  placeholder  Legacy hardcoded persona IPs (10.24.x.y) outside the compiler's
               template inputs (honeyfs/, txtcmds/, etc/, compiler.py) and tests.
               These ship un-rewritten and become a fleet-wide fingerprint.
  webhook      Discord/Slack webhook URLs.
  privkey      PEM/OpenSSH private key blocks.
  artifact     Tracked per-deployment artifacts (runtime/, data/, var/, persona.yaml,
               canaries.json, cowrie.json logs).
  denylist     Operator-specific strings from $OPSEC_DENYLIST (comma/newline separated;
               set it as a CI secret with your real VPS IPs, hostnames, handles).

A line containing ``opsec: allow`` is exempt (use sparingly, with justification).
Exit code 1 on any finding.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

ALLOW_PRAGMA = "opsec: allow"
SELF = Path(__file__).resolve().relative_to(ROOT).as_posix()

try:
    from veneer.verifier import _BANNED_PUBLIC_CANARIES as BANNED_CANARIES
except Exception:  # pragma: no cover - keep gate usable if verifier moves
    BANNED_CANARIES = (
        "AKIAX7Q4M9N2R5T8W3K6",
        "hf_kR9mP2xL7vN4qT8wY1zB5cF0jH3dG6sA",
        "hf_xK9mP2vQ8rT4nL7wB5cJ1yF6dH3sA0eU9z",
        "sk-vllm-prod-9f2c7e1a4b8d603e5a9c1f7b2d4e8a6c",
        "sk-dgx-internal-94f2a8c1e7b043d6a51f82c9e0b471d3",
    )

CANARY_ALLOWED = {"src/veneer/verifier.py", SELF}
PLACEHOLDER_RE = re.compile(r"(?<![\d.])10\.24\.\d{1,3}\.\d{1,3}(?![\d])")
PLACEHOLDER_ALLOWED_PREFIXES = ("honeyfs/", "txtcmds/", "etc/", "tests/", "src/cowrie/test/")
PLACEHOLDER_ALLOWED_FILES = {"src/veneer/compiler.py", SELF}
WEBHOOK_RE = re.compile(
    r"https?://(?:(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[\w-]+"
    r"|hooks\.slack\.com/services/[\w/]+)"
)
# Header followed by an actual base64 body (not just a string literal naming the header).
PRIVKEY_RE = re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----\r?\n[A-Za-z0-9+/=]{40,}")
ARTIFACT_RE = re.compile(
    r"^(?:runtime/|data/|var/|persona\.yaml$)|(?:^|/)canaries\.json$|(?:^|/)cowrie\.json(?:\.\S+)?$"
)


def tracked_files() -> list[str]:
    out = subprocess.run(
        ["git", "ls-files", "-z"], cwd=ROOT, check=True, capture_output=True
    ).stdout
    return [p for p in out.decode("utf-8", "replace").split("\0") if p]


def load_denylist() -> list[str]:
    raw = os.environ.get("OPSEC_DENYLIST", "")
    return [t.strip() for t in re.split(r"[,\n]", raw) if len(t.strip()) >= 4]


def scan() -> list[str]:
    findings: list[str] = []
    denylist = load_denylist()
    for rel in tracked_files():
        if ARTIFACT_RE.search(rel):
            findings.append(f"{rel}: [artifact] per-deployment file is tracked")
        path = ROOT / rel
        try:
            data = path.read_bytes()
        except OSError:
            continue
        if b"\0" in data[:8192]:
            continue  # binary
        text = data.decode("utf-8", "replace")
        for m in PRIVKEY_RE.finditer(text):
            findings.append(f"{rel}:{text.count(chr(10), 0, m.start()) + 1}: [privkey] private key material")
        for lineno, line in enumerate(text.splitlines(), 1):
            if ALLOW_PRAGMA in line:
                continue
            where = f"{rel}:{lineno}"
            if rel not in CANARY_ALLOWED:
                for tok in BANNED_CANARIES:
                    if tok in line:
                        findings.append(f"{where}: [canary] static canary token {tok[:8]}...")
            if (
                rel not in PLACEHOLDER_ALLOWED_FILES
                and not rel.startswith(PLACEHOLDER_ALLOWED_PREFIXES)
                and not Path(rel).name.startswith("test_")
                and PLACEHOLDER_RE.search(line)
            ):
                findings.append(f"{where}: [placeholder] legacy persona IP {PLACEHOLDER_RE.search(line).group(0)}")
            if WEBHOOK_RE.search(line):
                findings.append(f"{where}: [webhook] webhook URL")
            for tok in denylist:
                if tok in line:
                    findings.append(f"{where}: [denylist] operator-specific string")
    return findings


def main() -> int:
    findings = scan()
    if findings:
        print(f"OpSec leak gate FAILED ({len(findings)} finding(s)):")
        for f in findings:
            print(f"  {f}")
            if os.environ.get("GITHUB_ACTIONS") == "true":
                file_part, _, msg = f.partition(": ")
                file_name, _, line_no = file_part.partition(":")
                print(f"::error file={file_name},line={line_no or 1}::{msg}")
        return 1
    print("OpSec leak gate passed: no static canaries, placeholders, webhooks, keys or artifacts.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
