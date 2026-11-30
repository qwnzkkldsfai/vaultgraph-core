"""Zero-Dependency Sample Corpus Store & 1-Hop Entity Graph+RRF Retriever.

Designed strictly for the MIT Open-Core `vaultgraph-core` quickstart and evaluation
harness over public sample corpora (`--corpus sample`).
"""

from __future__ import annotations

import json
import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from vaultgraph_core.license_guard import resolve_data_file

_TOKEN_RE = re.compile(r"[A-Za-z0-9]+(?:[:.\-_][A-Za-z0-9]+)*")


def tokenize(text: str) -> list[str]:
    tokens: list[str] = []
    for raw in _TOKEN_RE.findall(text.lower()):
        tokens.append(raw)
        if any(sep in raw for sep in (":", "-", "_", ".")):
            for part in re.split(r"[:\-_.]+", raw):
                if len(part) >= 2:
                    tokens.append(part)
    return tokens


@dataclass
class SampleSearchHit:
    section_id: str
    title: str
    framework: str
    text: str
    score: float
    source_url: str
    matched_entities: list[str] = field(default_factory=list)


class SampleGraphStore:
    """In-memory BM25-like lexical + 1-hop knowledge graph RRF sample store."""

    def __init__(self, corpus_path: Path | None = None) -> None:
        self.corpus_path = corpus_path or resolve_data_file("eval", "sample_corpus.json")
        self.documents: list[dict[str, Any]] = []
        self.edges: list[dict[str, str]] = []
        self._adj: dict[str, set[str]] = defaultdict(set)
        self._entity_to_docs: dict[str, list[int]] = defaultdict(list)
        self._doc_tf: list[Counter[str]] = []
        self._idf: dict[str, float] = {}
        self._loaded = False

    def load(self) -> None:
        if self._loaded:
            return
        payload = json.loads(self.corpus_path.read_text(encoding="utf-8"))
        self.documents = list(payload.get("documents", []))
        self.edges = list(payload.get("graph_edges", []))

        df: Counter[str] = Counter()
        for idx, doc in enumerate(self.documents):
            blob = " ".join(
                [
                    str(doc.get("section_id", "")),
                    str(doc.get("title", "")),
                    str(doc.get("text", "")),
                    " ".join(str(e) for e in doc.get("entities", [])),
                ]
            )
            tf = Counter(tokenize(blob))
            self._doc_tf.append(tf)
            for term in tf:
                df[term] += 1
            for ent in doc.get("entities", []):
                key = str(ent).upper()
                self._entity_to_docs[key].append(idx)
            sec = str(doc.get("section_id", "")).upper()
            if sec:
                self._entity_to_docs[sec].append(idx)

        n_docs = max(1, len(self.documents))
        self._idf = {t: math.log((n_docs + 1.0) / (freq + 0.5)) + 1.0 for t, freq in df.items()}

        for edge in self.edges:
            src = str(edge.get("source", "")).upper()
            dst = str(edge.get("target", "")).upper()
            if src and dst:
                self._adj[src].add(dst)
                self._adj[dst].add(src)

        self._loaded = True

    def _lexical_scores(self, query: str) -> list[tuple[int, float]]:
        q_terms = tokenize(query)
        scored: list[tuple[int, float]] = []
        for idx, tf in enumerate(self._doc_tf):
            doc_len = max(1, sum(tf.values()))
            score = 0.0
            for term in q_terms:
                if term in tf:
                    score += (tf[term] / doc_len) * self._idf.get(term, 1.0)
            scored.append((idx, score))
        scored.sort(key=lambda item: (-item[1], item[0]))
        return scored

    def graph_neighbors(self, entity: str, *, limit: int = 20) -> dict[str, Any]:
        self.load()
        key = entity.strip().upper()
        neighbors = sorted(self._adj.get(key, set()))[:limit]
        linked_sections: list[str] = []
        for idx in self._entity_to_docs.get(key, []):
            linked_sections.append(str(self.documents[idx]["section_id"]))
        for nb in neighbors:
            for idx in self._entity_to_docs.get(nb, []):
                sec = str(self.documents[idx]["section_id"])
                if sec not in linked_sections:
                    linked_sections.append(sec)
        return {
            "entity": entity,
            "neighbor_count": len(neighbors),
            "neighbors": neighbors,
            "linked_sections": linked_sections[:limit],
        }

    def query(self, text: str, *, top_k: int = 5, mode: str = "hybrid") -> list[SampleSearchHit]:
        self.load()
        lex_ranked = self._lexical_scores(text)

        if mode == "baseline":
            # Naive chunk baseline: restrict strictly to lexical top-1-style window (`top_k=1` if top score dominates,
            # or pure lexical score ranking with zero entity expansion)
            out: list[SampleSearchHit] = []
            for idx, score in lex_ranked[:top_k]:
                if score <= 0.0 and out:
                    continue
                d = self.documents[idx]
                out.append(
                    SampleSearchHit(
                        section_id=str(d["section_id"]),
                        title=str(d["title"]),
                        framework=str(d["framework"]),
                        text=str(d["text"]),
                        score=round(score, 4),
                        source_url=str(d["source_url"]),
                        matched_entities=[],
                    )
                )
            return out

        # Hybrid: Lexical RRF + 1-hop Graph Neighbor Expansion from seed hits
        rrf_scores: dict[int, float] = defaultdict(float)
        matched_map: dict[int, list[str]] = defaultdict(list)

        for rank, (idx, lex_score) in enumerate(lex_ranked[: max(top_k, 4)], start=1):
            if lex_score > 0.0:
                rrf_scores[idx] += 1.0 / (20.0 + rank)

        seed_indices = [idx for idx, lex_score in lex_ranked[:2] if lex_score > 0.0]
        expanded_entities: set[str] = set()
        for s_idx in seed_indices:
            seed_doc = self.documents[s_idx]
            seed_keys = [str(seed_doc["section_id"]).upper()] + [
                str(e).upper() for e in seed_doc.get("entities", [])
            ]
            for sk in seed_keys:
                for nb in self._adj.get(sk, set()):
                    expanded_entities.add(nb)
                expanded_entities.add(sk)

        for ent in sorted(expanded_entities):
            for idx in self._entity_to_docs.get(ent, []):
                if idx not in seed_indices:
                    rrf_scores[idx] += 0.045
                if ent not in matched_map[idx]:
                    matched_map[idx].append(ent)

        final_ranked = sorted(rrf_scores.items(), key=lambda item: (-item[1], item[0]))[:top_k]
        hits: list[SampleSearchHit] = []
        for idx, score in final_ranked:
            d = self.documents[idx]
            hits.append(
                SampleSearchHit(
                    section_id=str(d["section_id"]),
                    title=str(d["title"]),
                    framework=str(d["framework"]),
                    text=str(d["text"]),
                    score=round(score, 4),
                    source_url=str(d["source_url"]),
                    matched_entities=matched_map[idx][:6],
                )
            )
        return hits
