"""
Embedder — Encodes exploit records into vector embeddings and manages FAISS index.

Uses sentence-transformers (all-MiniLM-L6-v2) for encoding.
FAISS for similarity search.

Embedding cache
---------------
Encoding 50+ exploit texts via sentence-transformers takes 5-10s on CPU. We
hash the (model_name + concatenated texts) and persist the embedding matrix
under ``.embedding_cache/`` so repeated runs of ``build_index`` reuse the
work. Disable with ``BRIDGESENTRY_EMBEDDING_CACHE=0``.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

import numpy as np

from .knowledge_base import ExploitKnowledgeBase

try:
    import faiss  # type: ignore
except Exception:  # pragma: no cover
    faiss = None


_DEFAULT_CACHE_DIR = ".embedding_cache"
_CACHE_FORMAT_VERSION = "v2"


def _embedding_cache_enabled() -> bool:
    flag = os.getenv("BRIDGESENTRY_EMBEDDING_CACHE", "1").strip().lower()
    return flag not in {"0", "false", "no", "off"}


def _embedding_cache_dir() -> Path:
    base = os.getenv("BRIDGESENTRY_EMBEDDING_CACHE_DIR", _DEFAULT_CACHE_DIR)
    path = Path(base)
    path.mkdir(parents=True, exist_ok=True)
    return path

class ExploitEmbedder:
    """Embed exploit descriptions and build FAISS index for retrieval."""

    def __init__(self, model_name: str = "all-MiniLM-L6-v2"):
        self.model_name = model_name
        self.index = None
        self._matrix: np.ndarray | None = None
        self._model = None
        self._sentence_transformers_unavailable = False
        self._embedding_backend: str | None = None
        self.exploit_texts: list[str] = []
        self.exploits: list[dict[str, Any]] = []

    def build_index(self, exploits: list[dict]) -> None:
        """Encode all exploits and build FAISS index.

        When the embedding cache is enabled (default), the encoded matrix is
        keyed on ``(model_name, joined_texts)`` and persisted as ``.npy`` so
        subsequent runs over the same KB skip the sentence-transformer pass.
        """
        self.exploits = exploits
        kb = ExploitKnowledgeBase()
        self.exploit_texts = [kb.to_text(e) for e in exploits]
        if not self.exploit_texts:
            self.index = None
            self._matrix = None
            return

        embeddings = self._load_or_encode_with_cache(self.exploit_texts)
        self._set_index(embeddings)

    def _load_or_encode_with_cache(self, texts: list[str]) -> np.ndarray:
        """Encode ``texts`` through sentence-transformers, hitting disk cache when possible."""
        if not _embedding_cache_enabled():
            return self._encode_texts(texts)

        key = self._cache_key(texts)
        cache_path = _embedding_cache_dir() / f"{key}.npy"
        metadata_path = cache_path.with_suffix(".json")
        if cache_path.exists() and metadata_path.exists():
            try:
                embeddings = np.load(cache_path)
                metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
                backend = metadata.get("backend")
                if (
                    metadata.get("format_version") == _CACHE_FORMAT_VERSION
                    and metadata.get("model_name") == self.model_name
                    and backend in {"sentence_transformer", "hash"}
                    and embeddings.ndim == 2
                    and embeddings.shape[1] == metadata.get("dimension")
                ):
                    self._embedding_backend = backend
                    self._sentence_transformers_unavailable = backend == "hash"
                    return embeddings
            except (OSError, ValueError, json.JSONDecodeError):
                # Corrupt cache file — fall through and overwrite below.
                pass

        embeddings = self._encode_texts(texts)
        if self._embedding_backend is None:
            self._embedding_backend = "sentence_transformer"
        try:
            # ``cache_path`` already ends in ``.npy`` so np.save writes there directly.
            # Skip atomic rename: a partially-written file is still cheaper to overwrite
            # than the encode pass, and the load path tolerates corrupt files.
            np.save(cache_path, embeddings)
            metadata_path.write_text(
                json.dumps(
                    {
                        "format_version": _CACHE_FORMAT_VERSION,
                        "model_name": self.model_name,
                        "backend": self._embedding_backend,
                        "dimension": int(embeddings.shape[1]),
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
        except OSError:
            # Best-effort cache; never block the pipeline.
            pass
        return embeddings

    def _cache_key(self, texts: list[str]) -> str:
        material = (
            _CACHE_FORMAT_VERSION
            + "\n"
            + self.model_name
            + "\n---\n"
            + "\n\n".join(texts)
        )
        return hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]

    def search(self, query: str, top_k: int = 5) -> list[dict]:
        """Retrieve top-k most similar exploits for a given query."""
        if not self.exploits or self._matrix is None:
            return []

        top_k = max(1, min(top_k, len(self.exploits)))
        backend_before_query = self._embedding_backend
        q = self._encode_texts([query])
        if (
            backend_before_query == "sentence_transformer"
            and self._embedding_backend == "hash"
        ) or q.shape[1] != self._matrix.shape[1]:
            # Keep the index and query in the same vector space if model
            # inference becomes unavailable after index construction.
            self._embedding_backend = "hash"
            self._sentence_transformers_unavailable = True
            self._set_index(self._hash_embeddings(self.exploit_texts))
            q = self._hash_embeddings([query])

        if faiss is not None and self.index is not None and hasattr(self.index, "search"):
            emb = self._matrix.copy()
            qn = q.copy()
            faiss.normalize_L2(emb)
            faiss.normalize_L2(qn)
            _, idxs = self.index.search(qn, top_k)
            return [self.exploits[i] for i in idxs[0] if 0 <= i < len(self.exploits)]

        # Numpy fallback
        mat = self._matrix
        qv = q[0]
        scores = self._cosine_scores(mat, qv)
        ranked = np.argsort(scores)[::-1][:top_k]
        return [self.exploits[int(i)] for i in ranked]

    def save_index(self, path: str) -> None:
        """Persist FAISS index to disk."""
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        if faiss is not None and self.index is not None and hasattr(self.index, "ntotal"):
            faiss.write_index(self.index, str(p))
        else:
            payload = {"model_name": self.model_name, "exploit_texts": self.exploit_texts}
            p.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    def load_index(self, path: str) -> None:
        """Load FAISS index from disk."""
        p = Path(path)
        if not p.exists():
            raise FileNotFoundError(path)
        if faiss is not None and p.suffix in {".faiss", ".index"}:
            self.index = faiss.read_index(str(p))
        else:
            data = json.loads(p.read_text(encoding="utf-8"))
            self.model_name = data.get("model_name", self.model_name)
            self.exploit_texts = data.get("exploit_texts", [])
            self._matrix = self._encode_texts(self.exploit_texts) if self.exploit_texts else None
            self.index = "numpy_cosine"

    def _encode_texts(self, texts: list[str]) -> np.ndarray:
        # Lazy import: sentence_transformers can pull in TF / NumPy edge cases on import;
        # keep the module import-free until embeddings are actually needed.
        if self._sentence_transformers_unavailable:
            self._embedding_backend = "hash"
            return self._hash_embeddings(texts)

        try:
            if self._model is None:
                os.environ.setdefault("USE_TF", "0")
                os.environ.setdefault("TRANSFORMERS_NO_TF", "1")
                from sentence_transformers import SentenceTransformer  # type: ignore

                self._model = SentenceTransformer(self.model_name)
            vectors = self._model.encode(texts, normalize_embeddings=False)
            self._embedding_backend = "sentence_transformer"
            return np.asarray(vectors, dtype=np.float32)
        except Exception:  # pragma: no cover
            self._sentence_transformers_unavailable = True
            self._embedding_backend = "hash"
            return self._hash_embeddings(texts)

    def _hash_embeddings(self, texts: list[str]) -> np.ndarray:
        return np.asarray([self._hash_embed(t) for t in texts], dtype=np.float32)

    def _hash_embed(self, text: str, dim: int = 256) -> np.ndarray:
        vec = np.zeros(dim, dtype=np.float32)
        for token in text.lower().split():
            digest = hashlib.sha256(token.encode("utf-8")).digest()
            idx = int.from_bytes(digest[:8], "big") % dim
            vec[idx] += 1.0
        norm = np.linalg.norm(vec) + 1e-8
        return vec / norm

    def _cosine_scores(self, matrix: np.ndarray, query: np.ndarray) -> np.ndarray:
        m_norm = np.linalg.norm(matrix, axis=1) + 1e-8
        q_norm = np.linalg.norm(query) + 1e-8
        return (matrix @ query) / (m_norm * q_norm)

    def _set_index(self, embeddings: np.ndarray) -> None:
        self._matrix = embeddings
        if faiss is not None:
            dim = embeddings.shape[1]
            idx = faiss.IndexFlatIP(dim)
            normalized = embeddings.copy()
            faiss.normalize_L2(normalized)
            idx.add(normalized)
            self.index = idx
        else:
            self.index = "numpy_cosine"
