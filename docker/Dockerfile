# syntax=docker/dockerfile:1
# Veneer image: one image, three roles (ssh / beacon / elf-emu) selected by the compose
# entrypoint, each under its OWN unprivileged uid so a compromise of one role cannot read
# another's data. Code is root-owned and read-only to every runtime user.
#
#   veneer-ssh    10001  SSH honeypot            data/ssh      (+ SSH host keys)
#   veneer-beacon 10002  AI/infra beacon         data/beacon
#   veneer-emu    10003  Unicorn ELF emulator    nothing (no runtime/, no data/, no network)
#   veneer-sock   10010  shared *primary gid* of the ssh and emu containers: owns only
#                        the emulator unix socket (compose sets user: "10001:10010" /
#                        "10003:10010"); it owns no files.
FROM python:3.12-slim

ARG VENEER_SSH_UID=10001
ARG VENEER_BEACON_UID=10002
ARG VENEER_EMU_UID=10003
ARG VENEER_SOCK_GID=10010
# Set to 0 to skip the optional Unicorn ELF emulator dependency.
ARG INSTALL_UNICORN=1

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/opt/veneer/src \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    VENEER_RUNTIME_DIR=/opt/veneer/runtime \
    VENEER_DATA_DIR=/opt/veneer/data \
    VENEER_PROFILE=/opt/veneer/runtime/profile.json \
    VENEER_SSH_CFG=/opt/veneer/runtime/ssh.cfg

RUN groupadd --system --gid "${VENEER_SOCK_GID}" veneer-sock \
 && groupadd --system --gid "${VENEER_SSH_UID}" veneer-ssh \
 && groupadd --system --gid "${VENEER_BEACON_UID}" veneer-beacon \
 && groupadd --system --gid "${VENEER_EMU_UID}" veneer-emu \
 && useradd --system --uid "${VENEER_SSH_UID}" --gid veneer-ssh --home-dir /opt/veneer \
      --no-create-home --shell /usr/sbin/nologin veneer-ssh \
 && useradd --system --uid "${VENEER_BEACON_UID}" --gid veneer-beacon --home-dir /opt/veneer \
      --no-create-home --shell /usr/sbin/nologin veneer-beacon \
 && useradd --system --uid "${VENEER_EMU_UID}" --gid veneer-emu --home-dir /opt/veneer \
      --no-create-home --shell /usr/sbin/nologin veneer-emu

WORKDIR /opt/veneer

# Dependency layer first for better build caching.
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src ./src
RUN pip install . \
 && if [ "${INSTALL_UNICORN}" = "1" ]; then \
      pip install "unicorn>=2.0" || echo "WARN: unicorn unavailable; ELF emulation disabled"; \
    fi

COPY scripts ./scripts
COPY presets ./presets
COPY etc ./etc
COPY honeyfs ./honeyfs
COPY txtcmds ./txtcmds
COPY docker/healthcheck.py ./docker/healthcheck.py

# Pre-build bytecode and the Twisted plugin cache (the tree is read-only at runtime),
# then create the mount points. Writable per role: data/ssh (veneer-ssh), data/beacon
# (veneer-beacon) and the emu socket directory (veneer-emu, group veneer-sock) only.
RUN python -m compileall -q src scripts docker \
 && python -c "from twisted.plugin import IPlugin, getPlugins; list(getPlugins(IPlugin))" \
 && mkdir -p runtime data/ssh/log data/ssh/downloads data/ssh/tty \
      data/beacon/log data/beacon/downloads /run/cowrie-elf-emu \
 && chown -R veneer-ssh:veneer-ssh data/ssh \
 && chown -R veneer-beacon:veneer-beacon data/beacon \
 && chown veneer-emu:veneer-sock /run/cowrie-elf-emu \
 && chmod 0711 data \
 && chmod 0700 data/ssh data/beacon \
 && chmod 0770 /run/cowrie-elf-emu

# Default for ad-hoc `docker run` (CLI, presets); compose overrides `user:` per service.
USER veneer-ssh:veneer-ssh

# Role-aware and zero-noise: inspects /proc/net/tcp, never connects to the honeypot.
HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
  CMD ["python", "/opt/veneer/docker/healthcheck.py"]

ENTRYPOINT ["veneer"]
CMD ["--help"]
