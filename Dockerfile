FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY engine ./engine
COPY rules ./rules
COPY feeds ./feeds
COPY sample_logs ./sample_logs

RUN mkdir -p /app/data

ENV TDE_DB_PATH=/app/data/tde.db
EXPOSE 8000 5514/udp

CMD ["uvicorn", "engine.main:app", "--host", "0.0.0.0", "--port", "8000"]
