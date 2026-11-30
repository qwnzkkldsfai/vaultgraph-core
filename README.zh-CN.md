# VaultGraph Core（MIT 开源核心版）

> **无 AGPL 污染依赖审计器 + 1-Hop 知识图谱样本评测框架 + 零第三方依赖 `stdio` MCP 服务**

英文文档请见 [README.md](./README.md)。

---

## 为什么构建 VaultGraph Core？

许多本地 PDF / GraphRAG 开源模板暗含 `PyMuPDF`（`AGPL-3.0`）、`Marker` / `SuryaOCR`（`CC-BY-NC-SA-4.0` 非商用权重）或定制商用排他条款，同时动辄消耗高额云端 LLM Token。

**VaultGraph Core** 将经过验证的零传染检测与轻量评测核心以 **MIT 协议**开源：

1. **`vaultgraph license-audit`**：静态扫描 Python AST 与依赖清单，拦截 AGPL/GPL/SSPL/CC-BY-NC 传染包。
2. **`vaultgraph eval --golden --corpus sample`**：在本地零费用、同 `top_k=2` 口径下对比纯关键词基线（`0.50`）与 1-Hop 图谱扩展 RRF（`1.00`，`+50.0 pp`）的跨条款多跳召回增益（`< 1s`）。
3. **`vaultgraph mcp-stdio`**：纯 Python 标准库实现的 JSON-RPC 2.0 `stdio` MCP 服务端（`vg_query`、`vg_graph_neighbors`、`vg_license_audit`），开箱接入 Cursor / Claude Code / Codex / Antigravity。

## 60 秒快速验证

```bash
git clone https://github.com/qwnzkkldsfai/vaultgraph-core.git && cd vaultgraph-core
# Linux / macOS:
python3 -m venv .venv
.venv/bin/python -m pip install -e .
.venv/bin/vaultgraph doctor
.venv/bin/vaultgraph license-audit
.venv/bin/vaultgraph eval --golden --corpus sample
.venv/bin/vaultgraph mcp-stdio   # 监听 JSON-RPC 2.0 stdin，按 Ctrl-C 退出

# Windows PowerShell:
# python -m venv .venv
# .venv\Scripts\python.exe -m pip install -e .
# .venv\Scripts\vaultgraph.exe doctor
# .venv\Scripts\vaultgraph.exe license-audit
# .venv\Scripts\vaultgraph.exe eval --golden --corpus sample
```

如需生产级 7 大合规标准全量摄入管线或已预编译 7 框架知识图谱 `.tar.zst` 快照（`91.11% Precision@5`，冷启动 `2.33s`），可直接通过以下官方通道获取：

- **$79 VaultGraph Clean-Room Appliance（完整零 AGPL 本地工作站）**：[Ko-fi 美元秒到账](https://ko-fi.com/s/a5413ebffe) · [Gumroad](https://citizenjie.gumroad.com/l/vaultgraph-appliance-v1)
- **$149 VaultGraph Pro + 预编译七大合规大脑快照**：[Ko-fi 美元秒到账](https://ko-fi.com/s/7fc5c03303) · [Gumroad](https://citizenjie.gumroad.com/l/vaultgraph-pro-brain-v1)
- **公开实时求生看板（全系 6 档）**：<https://qwnzkkldsfai.github.io/operation-self-sustain/> · **Ko-fi 商店总页**：<https://ko-fi.com/operation_self_sustain/shop>
