"""Embeddings + two separate FAISS indexes (policy, precedent). Normalized vectors, inner-product == cosine.

Policies are indexed one whole clause per vector. Precedent index holds static cases and (Phase 4)
verified fraud memory, distinguished by `source` metadata.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
from pathlib import Path

import faiss
import numpy as np

from data.database import ROOT, load_settings

DEFAULT_MODEL = "BAAI/bge-small-en-v1.5"  # selected by evaluation/evaluate_retrieval.py
# Model-specific *query* prefixes (documents are encoded without a prefix).
QUERY_PREFIX = {"BAAI/bge-small-en-v1.5": "Represent this sentence for searching relevant passages: "}

_models: dict = {}
_lock = threading.Lock()


def model_name() -> str:
    return os.environ.get("EMBEDDING_MODEL") or DEFAULT_MODEL


def get_model(name: str | None = None):
    """Load once per process (Streamlit wraps this in st.cache_resource where useful)."""
    name = name or model_name()
    with _lock:
        if name not in _models:
            from sentence_transformers import SentenceTransformer
            _models[name] = SentenceTransformer(name)
        return _models[name]


def encode_docs(texts: list[str], name: str | None = None) -> np.ndarray:
    return np.asarray(get_model(name).encode(texts, normalize_embeddings=True, show_progress_bar=False), dtype="float32")


def encode_queries(texts: list[str], name: str | None = None) -> np.ndarray:
    name = name or model_name()
    pre = QUERY_PREFIX.get(name, "")
    return np.asarray(get_model(name).encode([pre + t for t in texts], normalize_embeddings=True, show_progress_bar=False), dtype="float32")


def policy_doc(p: dict) -> str:
    """Whole clause as one chunk: keeps conditions, exceptions, evidence, constraints."""
    return (f"{p['policy_id']} {p['title']}. {p['summary']} Conditions: " + "; ".join(p["conditions"]) +
            ". Exceptions: " + "; ".join(p["exceptions"]) + ". Required evidence: " + "; ".join(p["required_evidence"]) +
            ". Constraints: " + p["recommendation_constraints"])


def load_policies() -> list[dict]:
    return json.loads((ROOT / "data" / "policies.json").read_text(encoding="utf-8"))


def load_precedents() -> list[dict]:
    return json.loads((ROOT / "data" / "precedents.json").read_text(encoding="utf-8"))


class VectorIndex:
    """Flat inner-product FAISS index + parallel metadata list. Small data => exact search."""

    def __init__(self, name: str, embed_model: str):
        self.name, self.embed_model = name, embed_model
        self.meta: list[dict] = []
        self.index: faiss.Index | None = None
        self.fingerprint = ""

    def build(self, docs: list[str], metas: list[dict]) -> None:
        vecs = encode_docs(docs, self.embed_model)
        self.index = faiss.IndexFlatIP(vecs.shape[1])
        self.index.add(vecs)
        self.meta = list(metas)
        self.fingerprint = hashlib.sha256(("|".join(docs) + self.embed_model).encode()).hexdigest()[:16]

    def add(self, doc: str, meta: dict) -> int:
        vec = encode_docs([doc], self.embed_model)
        self.index.add(vec)
        self.meta.append(meta)
        return len(self.meta) - 1

    def search(self, query: str, k: int, min_score: float = 0.0, predicate=None) -> list[dict]:
        """Top-k by cosine; predicate filters metadata (applied before cutting to k)."""
        if self.index is None or not self.meta:
            return []
        q = encode_queries([query], self.embed_model)
        n = len(self.meta)
        scores, ids = self.index.search(q, n)       # exact; rank everything then filter (tiny index)
        out = []
        for s, i in zip(scores[0], ids[0]):
            if i < 0 or float(s) < min_score:
                continue
            if predicate and not predicate(self.meta[i]):
                continue
            out.append({**self.meta[i], "score": round(float(s), 4), "vector_id": int(i)})
            if len(out) >= k:
                break
        return out

    def save(self, directory: Path) -> None:
        directory.mkdir(parents=True, exist_ok=True)
        faiss.write_index(self.index, str(directory / f"{self.name}.faiss"))
        (directory / f"{self.name}.meta.json").write_text(json.dumps(
            dict(embed_model=self.embed_model, fingerprint=self.fingerprint, meta=self.meta)), encoding="utf-8")


def indexes_dir() -> Path:
    return ROOT / load_settings()["paths"]["indexes"]


def build_policy_index(embed_model: str | None = None, as_of: str | None = None) -> VectorIndex:
    embed_model = embed_model or model_name()
    pols = load_policies()
    idx = VectorIndex("policy", embed_model)
    idx.build([policy_doc(p) for p in pols], pols)
    return idx


ACTIVE_MEMORY = ("VERIFIED", "CORRECTED")


def summary_hash(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:12]


def dynamic_meta(row) -> dict:
    return dict(source="dynamic", memory_id=row["memory_id"], case_id=row["memory_id"], fraud_category=row["fraud_category"],
                verified_outcome="CONFIRMED_FRAUD", resolved_at=row["confirmed_at"], text=row["sanitized_summary"],
                summary_hash=summary_hash(row["sanitized_summary"]))


def build_precedent_index(embed_model: str | None = None, db: str | None = None, all_active: bool = False) -> VectorIndex:
    """Static precedents + (when db given) ACTIVE, INDEXED fraud-memory rows from SQLite (authoritative).
    Rows that are PENDING/FAILED/INVALIDATED are not searchable until recovered/rebuilt."""
    embed_model = embed_model or model_name()
    docs, metas = [], []
    for p in load_precedents():
        docs.append(p["text"]); metas.append(p)
    if db:
        from data.database import connect
        c = connect(db)
        try:
            extra = "" if all_active else " AND index_status='INDEXED'"      # normal start: only rows already indexed
            rows = c.execute("SELECT * FROM fraud_memory WHERE verification_status IN ('VERIFIED','CORRECTED')" + extra +
                             " ORDER BY created_at").fetchall()
        except Exception:
            rows = []
        finally:
            c.close()
        for r in rows:
            docs.append(r["sanitized_summary"]); metas.append(dynamic_meta(r))
    idx = VectorIndex("precedent", embed_model)
    idx.build(docs, metas)
    return idx


_cache: dict = {}


def policy_index() -> VectorIndex:
    """Policies are immutable at runtime -> safe to cache for the process."""
    key = ("policy", model_name())
    if key not in _cache:
        _cache[key] = build_policy_index()
    return _cache[key]


def precedent_index(db: str | None = None, refresh: bool = False) -> VectorIndex:
    """Cached per (embedding model, database). Memory writes update the cached index in place; rebuild/invalidate
    callers use drop_precedent_cache()."""
    key = ("precedent", model_name(), str(db))
    if refresh or key not in _cache:
        _cache[key] = build_precedent_index(db=db)
    return _cache[key]


def set_precedent_index(db: str | None, idx: VectorIndex) -> None:
    _cache[("precedent", model_name(), str(db))] = idx


def drop_precedent_cache(db: str | None = None) -> None:
    for k in [k for k in _cache if k[0] == "precedent" and (db is None or k[2] == str(db))]:
        _cache.pop(k)


def clear_cache() -> None:
    _cache.clear()


def search_policies(query: str, k: int, min_score: float, as_of: str | None = None) -> list[dict]:
    """Active + effective policies only; returns the complete clause."""
    def ok(p):
        return p.get("status") == "ACTIVE" and (as_of is None or p["effective_date"] <= as_of[:10])
    return policy_index().search(query, k, min_score, ok)


def search_precedents(query: str, k: int, min_score: float, as_of: str | None = None, source: str = "static",
                      db: str | None = None) -> list[dict]:
    def ok(m):
        return m.get("source") == source and (as_of is None or m.get("resolved_at", "") < as_of)
    return precedent_index(db).search(query, k, min_score, ok)


def warm_up(db: str | None = None) -> None:
    """Load the embedding model and build both indexes. Call at app/investigation start, OUTSIDE tool
    timeouts, so the first tool call is not charged the cold-start cost."""
    policy_index()
    precedent_index(db)
    encode_queries(["warm up"])
