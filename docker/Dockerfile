FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/opt/veneer/src

RUN groupadd -r veneer && useradd -r -g veneer -d /opt/veneer -s /usr/sbin/nologin veneer

WORKDIR /opt/veneer
COPY pyproject.toml LICENSE NOTICE ./
COPY src ./src
COPY scripts ./scripts
COPY presets ./presets
COPY etc ./etc
COPY honeyfs ./honeyfs
COPY txtcmds ./txtcmds

RUN pip install --no-cache-dir . && chown -R veneer:veneer /opt/veneer

USER veneer
ENTRYPOINT ["veneer"]
