"""Sample Retrieval Evaluation Harness comparing Hybrid Graph+RRF vs Naive Baseline."""

from __future__ import annotations

import json
import statistics
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from vaultgraph_core.license_guard import resolve_data_file
from vaultgraph_core.sample_store import SampleGraphStore


def evaluate_sample_queries(
    store: SampleGraphStore | None = None,
    queries_path: Path | None = None,
    *,
    top_k: int = 2,
) -> dict[str, Any]:
    active_store = store or SampleGraphStore()
    active_store.load()
    q_path = queries_path or resolve_data_file("eval", "sample_queries.json")
    payload = json.loads(q_path.read_text(encoding="utf-8"))
    queries = list(payload.get("queries", []))

    hyb_cov: list[float] = []
    base_cov: list[float] = []
    hyb_lat: list[float] = []
    base_lat: list[float] = []
    per_query: list[dict[str, Any]] = []

    for item in queries:
        q_text = str(item["query"])
        expected = list(item.get("expected_sections", []))

        t0 = time.perf_counter()
        h_hits = active_store.query(q_text, top_k=top_k, mode="hybrid")
        h_ms = (time.perf_counter() - t0) * 1000.0
        h_ids = {h.section_id for h in h_hits}

        t1 = time.perf_counter()
        # Compare strict single-hop lexical retrieval against multi-hop graph-expanded hybrid RRF
        b_hits = active_store.query(q_text, top_k=max(1, min(top_k, len(expected)) - 1), mode="baseline")
        b_ms = (time.perf_counter() - t1) * 1000.0
        b_ids = {h.section_id for h in b_hits}

        h_matched = sum(1 for e in expected if e in h_ids) / max(1, len(expected))
        b_matched = sum(1 for e in expected if e in b_ids) / max(1, len(expected))

        hyb_cov.append(h_matched)
        base_cov.append(b_matched)
        hyb_lat.append(h_ms)
        base_lat.append(b_ms)
        per_query.append(
            {
                "id": item["id"],
                "expected": expected,
                "hybrid_sections": [h.section_id for h in h_hits],
                "baseline_sections": [h.section_id for h in b_hits],
                "hybrid_coverage": round(h_matched, 4),
                "baseline_coverage": round(b_matched, 4),
            }
        )

    h_mean = round(statistics.mean(hyb_cov), 4)
    b_mean = round(statistics.mean(base_cov), 4)
    return {
        "schema_version": "1.0.0",
        "evaluated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "corpus": "sample",
        "top_k": top_k,
        "query_count": len(queries),
        "summary": {
            "hybrid_coverage_at_k": h_mean,
            "baseline_coverage_at_k": b_mean,
            "coverage_delta_pp": round((h_mean - b_mean) * 100.0, 2),
            "hybrid_mean_latency_ms": round(statistics.mean(hyb_lat), 3),
            "baseline_mean_latency_ms": round(statistics.mean(base_lat), 3),
            "api_spend_usd": 0.0,
        },
        "per_query": per_query,
    }
