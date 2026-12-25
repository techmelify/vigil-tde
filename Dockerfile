FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    VIGIL_HOST=0.0.0.0 \
    VIGIL_PORT=8000 \
    VIGIL_DB_PATH=/app/data/vigil.db

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY pyproject.toml README.md ./
COPY vigil/ ./vigil/
COPY rules/ ./rules/
COPY threat_intel/ ./threat_intel/
COPY samples/ ./samples/

RUN pip install --no-cache-dir --no-deps . && mkdir -p /app/data

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health')"

CMD ["vigil", "serve", "--host", "0.0.0.0", "--port", "8000"]
