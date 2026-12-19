# Built and run by scripts/smoke_compose.py (A14); see README "Docker".
FROM python:3.11-slim
RUN useradd --create-home --uid 10001 app
WORKDIR /srv/pharmatrust
COPY pyproject.toml README.md ./
COPY app ./app
COPY frontend ./frontend
COPY evaluation ./evaluation
COPY deploy/entrypoint.sh /usr/local/bin/pharmatrust-entrypoint
# sed: the entrypoint must run even if a Windows checkout gave it CRLF line endings.
RUN pip install --no-cache-dir --default-timeout 120 --retries 5 . \
    && sed -i 's/\r$//' /usr/local/bin/pharmatrust-entrypoint \
    && chmod 755 /usr/local/bin/pharmatrust-entrypoint \
    && mkdir -p data pki models anchor /run/pharmatrust-secrets \
    && chown -R app:app /srv/pharmatrust /run/pharmatrust-secrets \
    && chmod 700 /run/pharmatrust-secrets
# The entrypoint briefly runs as root to read the host's mode-0600 key, then drops to app.
USER root
ENV PHARMATRUST_PKI_DIR=/srv/pharmatrust/pki/online
EXPOSE 8000
ENTRYPOINT ["/usr/local/bin/pharmatrust-entrypoint"]
