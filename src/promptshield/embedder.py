"""Multilingual embedding classifier for prompt-injection detection (Block A).

Uses `intfloat/multilingual-e5-small` with the required `"query: "` prefix,
normalizes text via `promptshield.normalizer.normalize`, caches embeddings on
disk as `.npy` files, and trains a balanced LogisticRegression head.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import joblib
import numpy as np
from sklearn.linear_model import LogisticRegression

from promptshield.normalizer import normalize

DEFAULT_MODEL_NAME = "intfloat/multilingual-e5-small"
E5_PREFIX = "query: "
DEFAULT_MAX_LENGTH = 256
DEFAULT_BATCH_SIZE = 32
SEED = 42


def prepare_e5_texts(texts: list[str] | tuple[str, ...]) -> list[str]:
    """Normalize each text (Day 7) and prepend the E5 query prefix."""
    return [f"{E5_PREFIX}{normalize(str(t)).text}" for t in texts]


def _cache_key(
    prepared_texts: list[str],
    model_name: str,
    max_length: int,
) -> str:
    h = hashlib.sha256()
    payload = json.dumps(
        {
            "model": model_name,
            "max_length": max_length,
            "texts": prepared_texts,
        },
        ensure_ascii=False,
    )
    h.update(payload.encode("utf-8"))
    return h.hexdigest()[:16]


class MultilingualEmbedder:
    """Lazy-loading wrapper around SentenceTransformer for E5 embeddings."""

    def __init__(
        self,
        model_name: str = DEFAULT_MODEL_NAME,
        max_length: int = DEFAULT_MAX_LENGTH,
        batch_size: int = DEFAULT_BATCH_SIZE,
        device: str = "cpu",
        cache_dir: str | Path | None = "data/processed/embed_cache",
    ) -> None:
        self.model_name = model_name
        self.max_length = max_length
        self.batch_size = batch_size
        self.device = device
        self.cache_dir = Path(cache_dir) if cache_dir is not None else None
        self._model = None

    def _get_model(self):
        if self._model is None:
            from sentence_transformers import SentenceTransformer

            model = SentenceTransformer(self.model_name, device=self.device)
            model.max_seq_length = self.max_length
            self._model = model
        return self._model

    def encode(
        self,
        texts: list[str] | tuple[str, ...],
        use_cache: bool = True,
        show_progress_bar: bool = False,
    ) -> np.ndarray:
        """Return L2-normalized float32 embeddings of shape (N, D)."""
        prepared = prepare_e5_texts(texts)
        if not prepared:
            return np.empty((0, 384), dtype=np.float32)

        cache_path: Path | None = None
        if use_cache and self.cache_dir is not None:
            key = _cache_key(prepared, self.model_name, self.max_length)
            cache_path = self.cache_dir / f"e5_{key}.npy"
            if cache_path.exists():
                return np.load(cache_path)

        model = self._get_model()
        embeddings = model.encode(
            prepared,
            batch_size=self.batch_size,
            normalize_embeddings=True,
            convert_to_numpy=True,
            show_progress_bar=show_progress_bar,
        ).astype(np.float32)

        if cache_path is not None:
            cache_path.parent.mkdir(parents=True, exist_ok=True)
            np.save(cache_path, embeddings)

        return embeddings


class EmbeddingClassifier:
    """Scikit-learn-compatible classifier backed by MultilingualEmbedder + LR."""

    def __init__(
        self,
        C: float = 1.0,
        model_name: str = DEFAULT_MODEL_NAME,
        max_length: int = DEFAULT_MAX_LENGTH,
        batch_size: int = DEFAULT_BATCH_SIZE,
        device: str = "cpu",
        cache_dir: str | Path | None = "data/processed/embed_cache",
        embedder: MultilingualEmbedder | None = None,
    ) -> None:
        self.C = C
        self.model_name = model_name
        self.max_length = max_length
        self.batch_size = batch_size
        self.device = device
        self.cache_dir = Path(cache_dir) if cache_dir is not None else None
        self.embedder = embedder or MultilingualEmbedder(
            model_name=model_name,
            max_length=max_length,
            batch_size=batch_size,
            device=device,
            cache_dir=cache_dir,
        )
        self.clf = LogisticRegression(
            C=C,
            class_weight="balanced",
            max_iter=2000,
            random_state=SEED,
        )

    def fit(
        self,
        texts: list[str] | tuple[str, ...],
        labels: list[int] | tuple[int, ...],
        show_progress_bar: bool = False,
    ) -> "EmbeddingClassifier":
        X = self.embedder.encode(texts, show_progress_bar=show_progress_bar)
        return self.fit_embeddings(X, labels)

    def fit_embeddings(
        self,
        X: np.ndarray,
        labels: list[int] | tuple[int, ...],
    ) -> "EmbeddingClassifier":
        self.clf.fit(X, labels)
        return self

    def predict_proba(self, texts: list[str] | tuple[str, ...]) -> np.ndarray:
        X = self.embedder.encode(texts)
        return self.clf.predict_proba(X)

    def predict_proba_embeddings(self, X: np.ndarray) -> np.ndarray:
        return self.clf.predict_proba(X)

    def predict(self, texts: list[str] | tuple[str, ...]) -> np.ndarray:
        X = self.embedder.encode(texts)
        return self.clf.predict(X)

    def save(self, path: str | Path) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "C": self.C,
            "model_name": self.model_name,
            "max_length": self.max_length,
            "batch_size": self.batch_size,
            "device": self.device,
            "cache_dir": str(self.cache_dir) if self.cache_dir is not None else None,
            "clf": self.clf,
        }
        joblib.dump(payload, path)

    @classmethod
    def load(cls, path: str | Path) -> "EmbeddingClassifier":
        payload = joblib.load(Path(path))
        obj = cls(
            C=payload["C"],
            model_name=payload["model_name"],
            max_length=payload["max_length"],
            batch_size=payload["batch_size"],
            device=payload["device"],
            cache_dir=payload["cache_dir"],
        )
        obj.clf = payload["clf"]
        return obj
