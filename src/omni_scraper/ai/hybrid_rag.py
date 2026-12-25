"""Hybrid RAG Retrieval: SQLite FTS5 BM25 + Dense Cosine Semantic Vectors -> RRF Fusion -> Rerank."""

from __future__ import annotations

import hashlib
import math
import re
from typing import Any, Dict, List, Optional, Tuple

from ..core.storage import Storage
from .knowledge_base import KNOWLEDGE_CHUNKS

TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_.:=-]{1,40}")

# Lightweight domain concept expansion for offline semantic recall of paraphrases
CONCEPT_SYNONYMS: Dict[str, Tuple[str, ...]] = {
    "stolen": ("compromised", "breach", "leaked", "exposed", "pwned"),
    "leaked": ("exposed", "breach", "compromised", "paste", "dump"),
    "hacked": ("compromised", "breach", "unauthorized", "takeover"),
    "spoof": ("spoofing", "dmarc", "spf", "dkim", "phishing", "bec"),
    "impersonation": ("lookalike", "typosquatting", "homoglyph", "phishing", "brand"),
    "fake": ("lookalike", "typosquatting", "impersonation", "phishing"),
    "key": ("secret", "token", "akia", "ghp", "revoke", "credential"),
    "employee": ("staff", "corporate", "idp", "sso", "infostealer"),
    "photo": ("exif", "gps", "jpeg", "png", "metadata", "image"),
    "document": ("pdf", "docx", "ooxml", "metadata", "author"),
    "database": ("postgres", "mysql", "mongodb", "redis", "port", "uri"),
    "credit": ("payment_card", "luhn", "pci-dss", "pii"),
    "card": ("payment_card", "luhn", "pci-dss", "pii"),
    "dark": ("tor", "onion", "darkweb", "paste", "socks5h"),
    "phone": ("sim-swap", "voip", "mobile", "sms", "2fa"),
}


def _semantic_vector(text: str, dims: int = 256) -> List[float]:
    """
    Deterministic 256-dim semantic feature vector combining:
    - lowercased word tokens
    - domain concept synonym expansion (catches paraphrases like 'fake domain' -> typosquatting)
    - character 3-grams (catches morphological variants like 'spoof'/'spoofing')
    """
    vec = [0.0] * dims
    words = TOKEN_RE.findall((text or "").lower())
    features: List[Tuple[str, float]] = []
    for w in words:
        features.append((f"w:{w}", 2.0))
        for syn in CONCEPT_SYNONYMS.get(w, ()):
            features.append((f"w:{syn}", 1.25))
        if len(w) >= 4:
            for i in range(len(w) - 2):
                features.append((f"c:{w[i:i + 3]}", 0.5))

    for feat, weight in features:
        h = int(hashlib.blake2b(feat.encode("utf-8"), digest_size=4).hexdigest(), 16)
        idx = h % dims
        sign = 1.0 if (h & 1) == 0 else -1.0
        vec[idx] += sign * weight

    norm = math.sqrt(sum(v * v for v in vec))
    if norm > 0:
        vec = [v / norm for v in vec]
    return vec


def _cosine(a: List[float], b: List[float]) -> float:
    return sum(x * y for x, y in zip(a, b))


def _build_fts_query(query: str) -> str:
    tokens = []
    seen = set()
    for t in re.findall(r"[A-Za-z0-9_]{2,32}", (query or "").lower()):
        if t in ("and", "or", "not", "near", "the", "for", "with", "from", "that", "this"):
            continue
        if t not in seen:
            seen.add(t)
            tokens.append(f'"{t}"')
    return " OR ".join(tokens[:16])


class HybridRAGRetriever:
    """
    AI 2/5 — Hybrid Search (SQLite FTS5 BM25 + Semantic Cosine Vector) -> RRF Fusion -> Reranker.
    Every returned chunk includes verified provenance (`id`, `title`, `source_url`, `category`).
    """

    def __init__(self, storage: Storage):
        self.storage = storage
        self._vectors: Dict[str, List[float]] = {}
        self._chunks_by_id: Dict[str, Dict[str, Any]] = {}
        self.sync_knowledge_base()

    def sync_knowledge_base(self) -> int:
        count = self.storage.upsert_rag_chunks(KNOWLEDGE_CHUNKS)
        self._chunks_by_id.clear()
        self._vectors.clear()
        for chunk in self.storage.get_all_rag_chunks():
            cid = chunk["id"]
            self._chunks_by_id[cid] = chunk
            combined = f"{chunk['title']} {chunk['category']} {chunk['tags']} {chunk['content']}"
            self._vectors[cid] = _semantic_vector(combined)
        return count

    def retrieve(
        self,
        query: str,
        *,
        categories: Optional[List[str]] = None,
        top_k: int = 4,
    ) -> List[Dict[str, Any]]:
        if not query or not self._chunks_by_id:
            return []

        # 1. BM25 Keyword Leg (SQLite FTS5 — nails exact CVEs, AKIA, DMARC, ports)
        fts_q = _build_fts_query(query)
        bm25_hits = self.storage.search_rag_bm25(fts_q, limit=12) if fts_q else []
        bm25_ranks: Dict[str, int] = {row["id"]: idx + 1 for idx, row in enumerate(bm25_hits)}

        # 2. Semantic Vector Leg (cosine similarity with synonym + char-ngram embeddings)
        q_vec = _semantic_vector(query)
        sem_scores: List[Tuple[str, float]] = [
            (cid, _cosine(q_vec, c_vec)) for cid, c_vec in self._vectors.items()
        ]
        sem_scores.sort(key=lambda pair: pair[1], reverse=True)
        sem_ranks: Dict[str, int] = {cid: idx + 1 for idx, (cid, _) in enumerate(sem_scores)}
        sem_score_map: Dict[str, float] = dict(sem_scores)

        # 3. Reciprocal Rank Fusion (RRF, k=40) + Category/Tag Reranker
        rrf_k = 40.0
        cat_set = {c.lower() for c in (categories or []) if c}
        q_tokens = set(TOKEN_RE.findall(query.lower()))

        ranked: List[Dict[str, Any]] = []
        for cid, chunk in self._chunks_by_id.items():
            rrf = 0.0
            if cid in bm25_ranks:
                rrf += 1.0 / (rrf_k + bm25_ranks[cid])
            if sem_score_map.get(cid, 0.0) > 0.02:
                rrf += 1.0 / (rrf_k + sem_ranks[cid])

            # Reranker boost for exact category / tag alignment
            chunk_tags = set(TOKEN_RE.findall(chunk.get("tags", "").lower()))
            tag_overlap = len(q_tokens & chunk_tags)
            cat_boost = 0.008 if chunk.get("category", "").lower() in cat_set else 0.0
            rerank_score = round(rrf + cat_boost + min(0.015, tag_overlap * 0.003), 6)

            if rerank_score > 0:
                ranked.append(
                    {
                        "id": cid,
                        "doc_id": chunk["doc_id"],
                        "title": chunk["title"],
                        "category": chunk["category"],
                        "source_url": chunk["source_url"],
                        "content": chunk["content"],
                        "bm25_rank": bm25_ranks.get(cid),
                        "semantic_score": round(sem_score_map.get(cid, 0.0), 4),
                        "rerank_score": rerank_score,
                    }
                )

        ranked.sort(key=lambda x: x["rerank_score"], reverse=True)
        return ranked[: max(1, min(10, top_k))]

    def evaluate_recall_at_k(
        self, cases: List[Dict[str, Any]], k: int = 3
    ) -> Dict[str, Any]:
        """Compute deterministic Recall@K across labeled retrieval eval queries."""
        if not cases:
            return {"recall_at_k": 0.0, "passed": 0, "total": 0}
        hits = 0
        details = []
        for case in cases:
            expected_id = case["expected_chunk_id"]
            results = self.retrieve(
                case["query"],
                categories=case.get("categories"),
                top_k=k,
            )
            returned_ids = [r["id"] for r in results]
            hit = expected_id in returned_ids
            if hit:
                hits += 1
            details.append(
                {
                    "query": case["query"],
                    "expected": expected_id,
                    "returned": returned_ids,
                    "hit": hit,
                }
            )
        return {
            "k": k,
            "passed": hits,
            "total": len(cases),
            "recall_at_k": round(hits / len(cases), 4),
            "details": details,
        }
