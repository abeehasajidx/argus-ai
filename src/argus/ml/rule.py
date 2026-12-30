"""Baseline: a one-line rule, so the models have something simple to beat.

The rule is "flag the flow if ONE column is above (or below) a limit". The column is picked on
the TRAINING data only: the one that alone best separates attacks from normal (ROC-AUC). Its
limit is then chosen on validation by the same false-alarm budget as every other model, so
the comparison is fair.
"""
from __future__ import annotations

import numpy as np
from sklearn.metrics import roc_auc_score


class SingleColumnRule:
    def fit(self, X, y):
        best = (-1.0, None, 1)
        for c in X.columns:
            auc = roc_auc_score(y, X[c].to_numpy())
            sign = 1 if auc >= 0.5 else -1
            auc = max(auc, 1 - auc)
            if auc > best[0]:
                best = (auc, c, sign)
        self.train_auc_, self.column_, self.sign_ = best
        return self

    def score(self, X) -> np.ndarray:
        """Higher = more attack-like (the column, flipped if low values mean attack)."""
        return self.sign_ * X[self.column_].to_numpy(dtype=float)

    def describe(self, threshold: float) -> str:
        op, t = (">", threshold) if self.sign_ == 1 else ("<", -threshold)
        return f"flag if {self.column_} {op} {t:g}"
