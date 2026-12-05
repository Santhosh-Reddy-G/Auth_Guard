FROM python:3.12-slim

WORKDIR /app

COPY pyproject.toml ./
COPY authguard ./authguard
COPY api ./api
COPY lab ./lab
COPY bench ./bench
COPY targets.yaml ./

RUN pip install --no-cache-dir .

EXPOSE 8000 8090
