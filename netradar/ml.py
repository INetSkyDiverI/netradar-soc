"""Machine learning locale: Isolation Forest e baseline statistica (nessuna dipendenza)."""

from __future__ import annotations

import math
import random


def _average_path(n: int) -> float:
    if n <= 1:
        return 0.0
    return 2.0 * (math.log(n - 1) + 0.5772156649) - 2.0 * (n - 1) / n


class IsolationForest:
    def __init__(self, trees: int = 60, sample: int = 128, seed: int = 7):
        self.trees, self.sample = trees, sample
        self.random = random.Random(seed)
        self.forest: list = []
        self.size = 0

    def fit(self, rows: list[list[float]]):
        if len(rows) < 16:
            self.forest = []
            return
        self.size = min(self.sample, len(rows))
        depth = math.ceil(math.log2(self.size))
        self.forest = [self._build(self.random.sample(rows, self.size), depth) for _ in range(self.trees)]

    def _build(self, rows, depth):
        if depth <= 0 or len(rows) <= 1:
            return len(rows)
        features = [i for i in range(len(rows[0])) if min(r[i] for r in rows) < max(r[i] for r in rows)]
        if not features:
            return len(rows)
        feature = self.random.choice(features)
        low, high = min(r[feature] for r in rows), max(r[feature] for r in rows)
        split = self.random.uniform(low, high)
        return (feature, split,
                self._build([r for r in rows if r[feature] < split], depth - 1),
                self._build([r for r in rows if r[feature] >= split], depth - 1))

    def score(self, row: list[float]) -> float:
        """0..1: oltre circa 0.6 il campione e' isolato molto prima della media."""
        if not self.forest:
            return 0.0
        total = 0.0
        for node in self.forest:
            depth = 0
            while isinstance(node, tuple):
                node = node[2] if row[node[0]] < node[1] else node[3]
                depth += 1
            total += depth + _average_path(node)
        return 2.0 ** (-(total / len(self.forest)) / _average_path(self.size))


class Ewma:
    """Media e varianza esponenziali di una metrica."""

    def __init__(self, mean=0.0, var=0.0, count=0):
        self.mean, self.var, self.count = mean, var, count

    def zscore(self, value: float, floor: float) -> float:
        if self.count < 30:
            return 0.0
        return (value - self.mean) / max(math.sqrt(self.var), floor)

    def update(self, value: float, alpha: float = 0.02):
        if self.count == 0:
            self.mean = value
        alpha = max(alpha, 1.0 / (self.count + 1))
        delta = value - self.mean
        self.mean += alpha * delta
        self.var = (1 - alpha) * (self.var + alpha * delta * delta)
        self.count += 1
