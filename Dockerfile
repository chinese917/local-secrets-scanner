FROM python:3.13-slim

WORKDIR /app
COPY pyproject.toml README.md ./
COPY secret_scanner ./secret_scanner
RUN pip install --no-cache-dir .

ENTRYPOINT ["secret-scan"]
