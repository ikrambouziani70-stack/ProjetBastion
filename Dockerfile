FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    BASTION_HOST=0.0.0.0 \
    PORT=8000 \
    BASTION_DB_PATH=/data/bastion.db

WORKDIR /app

RUN groupadd --system bastion \
    && useradd --system --gid bastion --home-dir /app --shell /usr/sbin/nologin bastion \
    && mkdir -p /data \
    && chown -R bastion:bastion /app /data

COPY --chown=bastion:bastion \
    server.py \
    index.html \
    app.html \
    confidentialite.html \
    404.html \
    icon.svg \
    icon-180.png \
    icon-192.png \
    icon-512.png \
    icon-512-maskable.png \
    manifest.json \
    sw.js \
    bastion-fx.js \
    ./

USER bastion

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import os, urllib.request; port = os.environ.get('BASTION_PORT') or os.environ.get('PORT') or '8000'; urllib.request.urlopen(f'http://127.0.0.1:{port}/api/health', timeout=3)"]

CMD ["python", "server.py"]
