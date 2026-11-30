FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml _pep517.py LICENSE README.md README.zh-CN.md ./
COPY config ./config
COPY eval ./eval
COPY src ./src

RUN pip install --no-cache-dir .

ENTRYPOINT ["vaultgraph", "mcp-stdio"]
