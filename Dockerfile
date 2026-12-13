# NOT BUILT OR RUN in the development environment (no Docker available): review before use.
FROM python:3.11-slim
RUN useradd --create-home app
WORKDIR /srv/pharmatrust
COPY pyproject.toml README.md ./
COPY app ./app
COPY frontend ./frontend
COPY evaluation ./evaluation
RUN pip install --no-cache-dir . && mkdir -p data secrets pki models && chown -R app:app /srv/pharmatrust
USER app
ENV PHARMATRUST_PKI_DIR=/srv/pharmatrust/pki/online \
    PHARMATRUST_VAULT_MASTER_KEY_FILE=/srv/pharmatrust/secrets/master.key
EXPOSE 8000
CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
