"""Layer 3: a small text classifier.

Trains from the checked-in dataset at startup, in well under a second. That avoids shipping a
pickled model, which would run code when loaded, and keeps results reproducible.
"""

from __future__ import annotations

import re
from pathlib import Path

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import FeatureUnion, Pipeline

from app.config.settings import ROOT
from app.core.text import normalise

TRAINING_DIR = ROOT / "datasets" / "training"


def load_examples(directory: Path) -> tuple[list[str], list[int]]:
    """Read one example per line from attacks.txt (label 1) and benign.txt (label 0)."""
    texts: list[str] = []
    labels: list[int] = []
    for name, label in (("attacks.txt", 1), ("benign.txt", 0)):
        for line in (directory / name).read_text("utf-8").splitlines():
            if line.strip():
                texts.append(normalise(line))
                labels.append(label)
    return texts, labels


def build_pipeline() -> Pipeline:
    return Pipeline(
        [
            (
                "features",
                FeatureUnion(
                    [
                        ("word", TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True)),
                        (
                            "char",
                            TfidfVectorizer(
                                analyzer="char_wb", ngram_range=(3, 5), sublinear_tf=True
                            ),
                        ),
                    ]
                ),
            ),
            ("model", LogisticRegression(alpha=0.125, class_weight="balanced", max_iter=1000)),
        ]
    )


def windows(text: str, size: int = 3, limit: int = 200) -> list[str]:
    """Overlapping sentence windows, so one bad sentence is not averaged away in a long text."""
    sentences = [s for s in re.split(r"(?<=[.!?])\s+|\n+", text) if s.strip()]
    if len(sentences) <= size:
        return [text]
    return [" ".join(sentences[i : i + size]) for i in range(0, len(sentences) - 1, 2)][:limit]


class InjectionClassifier:
    name = "ml"

    def __init__(self, training_dir: Path = TRAINING_DIR) -> None:
        texts, labels = load_examples(training_dir)
        self._pipeline = build_pipeline().fit(texts, labels)

    def score(self, text: str) -> float:
        """Highest window score. Useful for ranking; it is not a probability of attack."""
        return float(self._pipeline.predict_proba(windows(normalise(text)))[:, 1].max())
