# SPDX-License-Identifier: BSD-3-Clause
"""Minimal ShellContext fake for bashparse safety tests."""

from __future__ import annotations

from twisted.internet.defer import Deferred, succeed


class FakeContext:
    """Minimal ShellContext: fixed variables and a recording substitution."""

    def __init__(self, env: dict[str, str] | None = None) -> None:
        self.env = env or {}
        self.substitutions: list[str] = []
        self.status = "0"

    def get_variable(self, name: str) -> str | None:
        return self.env.get(name)

    def get_status(self) -> str:
        return self.status

    def get_pid(self) -> str:
        return "4242"

    def command_substitution(self, source: str) -> Deferred[str]:
        self.substitutions.append(source)
        return succeed(f"<{source.strip()}>")
