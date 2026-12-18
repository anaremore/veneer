# syntax=docker/dockerfile:1
# Veneer image: one image, three roles (ssh / beacon / elf-emu) selected by the
# compose entrypoint. Code is root-owned and read-only to the runtime user.
FROM python:3.12-slim

ARG VENEER_UID=10001
ARG VENEER_GID=10001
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

RUN groupadd --system --gid "${VENEER_GID}" veneer \
 && useradd --system --uid "${VENEER_UID}" --gid veneer --home-dir /opt/veneer \
      --no-create-home --shell /usr/sbin/nologin veneer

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
# then create the mount points. Only data/ and the emu socket dir are writable.
RUN python -m compileall -q src scripts docker \
 && python -c "from twisted.plugin import IPlugin, getPlugins; list(getPlugins(IPlugin))" \
 && mkdir -p runtime data/log data/downloads data/tty /run/cowrie-elf-emu \
 && chown -R veneer:veneer data /run/cowrie-elf-emu \
 && chmod 0770 /run/cowrie-elf-emu

USER veneer:veneer

# Role-aware and zero-noise: inspects /proc/net/tcp, never connects to the honeypot.
HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
  CMD ["python", "/opt/veneer/docker/healthcheck.py"]

ENTRYPOINT ["veneer"]
CMD ["--help"]
