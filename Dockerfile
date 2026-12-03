FROM python:3.15-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin shadowpot \
    && chown -R shadowpot:shadowpot /app/logs /app/data /app/quarantine

USER 10001

EXPOSE 2222 8080

CMD ["python", "run.py", "--config", "config.yaml"]
