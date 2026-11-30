FROM python:3.12-slim

LABEL org.opencontainers.image.source="https://github.com/qwnzkkldsfai/vaultgraph-core"
LABEL org.opencontainers.image.description="AGPL-free GraphRAG license scanner, <60s eval harness, and zero-dependency stdio MCP server"
LABEL org.opencontainers.image.licenses="MIT"
LABEL io.modelcontextprotocol.server.name="io.github.qwnzkkldsfai/vaultgraph-core"

WORKDIR /app
COPY pyproject.toml _pep517.py LICENSE README.md README.zh-CN.md ./
COPY config ./config
COPY eval ./eval
COPY src ./src

RUN pip install --no-cache-dir .

ENTRYPOINT ["vaultgraph", "mcp-stdio"]
